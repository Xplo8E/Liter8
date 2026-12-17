#!/usr/bin/env python3
"""Host-side orchestration for `liter8 fw roothide` over normal-boot SSH."""

from __future__ import annotations

import os
import shlex
import shutil
import subprocess
import time
from pathlib import Path

from device_userspace_reboot import (
    SshResult,
    resolve_roothide_jbroot,
)
from liter8_workflow import Context, WorkflowError, main_guard


VALID_SUBCOMMANDS = frozenset({"status", "blacklist", "varclean", "rerandomize"})
VALID_BLACKLIST_ACTIONS = frozenset({"list", "add", "remove", "check", "mode"})
VALID_BLACKLIST_MODES = frozenset({"blacklist", "whitelist", "off"})

SSH_COMMON_OPTS = (
    "-o", "StrictHostKeyChecking=no",
    "-o", "UserKnownHostsFile=/dev/null",
    "-o", "LogLevel=ERROR",
    "-o", "ConnectTimeout=25",
    "-o", "HostKeyAlgorithms=+ecdsa-sha2-nistp521",
    "-o", "Ciphers=+aes128-ctr",
)


def _validate_token(value: str, label: str) -> str:
    if not value or len(value) > 1024:
        raise WorkflowError(f"invalid {label}: must be 1..1024 characters")
    if value.startswith("#"):
        raise WorkflowError(f"invalid {label}: must not start with '#'")
    for ch in value:
        code = ord(ch)
        if code <= 0x20 or code == 0x7F:
            raise WorkflowError(f"invalid {label}: contains whitespace or control character")
    return value


def _build_ssh_command(askpass: Path, host: str, port: str, remote_cmd: str) -> list[str]:
    return [
        str(askpass),
        "-p",
        "alpine",
        "ssh",
        *SSH_COMMON_OPTS,
        "-p",
        port,
        f"root@{host}",
        remote_cmd,
    ]


def _ssh_run(
    askpass: Path,
    host: str,
    port: str,
    remote_cmd: str,
    *,
    timeout: float = 60.0,
) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        _build_ssh_command(askpass, host, port, remote_cmd),
        capture_output=True,
        timeout=timeout,
    )


def _ensure_normal_boot_ssh(askpass: Path, host: str, port: str) -> tuple[subprocess.Popen[bytes] | None, str]:
    iproxy_proc: subprocess.Popen[bytes] | None = None
    probe = _ssh_run(askpass, host, port, "exit 0", timeout=15.0)
    if probe.returncode != 0:
        if host != "localhost" or port != "2222":
            raise WorkflowError(f"cannot reach root@{host} on port {port} over SSH")
        iproxy = shutil.which("iproxy")
        if not iproxy:
            raise WorkflowError("iproxy not found (brew install libimobiledevice)")
        iproxy_proc = subprocess.Popen(
            [iproxy, "2222:22"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        time.sleep(2.0)
        probe = _ssh_run(askpass, host, port, "exit 0", timeout=15.0)
        if probe.returncode != 0:
            iproxy_proc.terminate()
            try:
                iproxy_proc.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                iproxy_proc.kill()
            raise WorkflowError("SSH connection to normal-boot Dropbear failed")

    mounts = _ssh_run(askpass, host, port, "/sbin/mount", timeout=20.0)
    if mounts.returncode != 0:
        if iproxy_proc:
            iproxy_proc.terminate()
        raise WorkflowError("could not inspect device mounts over SSH")
    mount_text = mounts.stdout.decode("utf-8", errors="replace")
    if "md0 on /" in mount_text:
        if iproxy_proc:
            iproxy_proc.terminate()
        raise WorkflowError("device is in SSHRD; fw roothide requires a normal boot")
    return iproxy_proc, mount_text


def _build_remote_command(
    subcmd: str,
    jbroot: str,
    *,
    arg1: str,
    arg2: str,
    check_only: bool,
    reboot: bool,
) -> str:
    if subcmd == "status":
        return "/usr/local/bin/l8roothide status"

    if subcmd == "varclean":
        return "/usr/local/bin/l8roothide varclean --check" if check_only else "/usr/local/bin/l8roothide varclean"

    if subcmd == "rerandomize":
        if check_only and reboot:
            raise WorkflowError("fw roothide rerandomize --check cannot be combined with --reboot")
        parts = ["/usr/local/bin/l8roothide", "rerandomize"]
        if check_only:
            parts.append("--check")
        if reboot:
            parts.append("--reboot")
        return " ".join(parts)

    if subcmd == "blacklist":
        if arg1 not in VALID_BLACKLIST_ACTIONS:
            raise WorkflowError(
                f"unsupported blacklist action {arg1!r}; expected list, add, remove, check, or mode"
            )
        lhookctl = shlex.quote(f"{jbroot}/usr/bin/lhookctl")
        if arg1 == "list":
            if arg2:
                raise WorkflowError("fw roothide blacklist list takes no entry argument")
            return f"{lhookctl} blacklist list"
        if arg1 == "mode":
            if not arg2:
                return f"{lhookctl} blacklist mode"
            if arg2 not in VALID_BLACKLIST_MODES:
                raise WorkflowError(
                    f"unsupported blacklist mode {arg2!r}; expected blacklist, whitelist, or off"
                )
            return f"{lhookctl} blacklist mode {shlex.quote(arg2)}"
        entry = _validate_token(arg2, "blacklist entry")
        return f"{lhookctl} blacklist {arg1} {shlex.quote(entry)}"

    raise WorkflowError(f"unsupported fw roothide subcommand: {subcmd!r}")


def run_roothide() -> None:
    context = Context.load()
    subcmd = os.environ.get("LITER8_ROOTHIDE_SUBCMD", "").strip()
    if subcmd not in VALID_SUBCOMMANDS:
        raise WorkflowError(
            f"unsupported LITER8_ROOTHIDE_SUBCMD={subcmd!r}; expected status, blacklist, varclean, or rerandomize"
        )
    arg1 = os.environ.get("LITER8_ROOTHIDE_ARG1", "").strip()
    arg2 = os.environ.get("LITER8_ROOTHIDE_ARG2", "").strip()
    check_only = os.environ.get("LITER8_CHECK_ONLY") == "1"
    reboot = os.environ.get("LITER8_ROOTHIDE_REBOOT") == "1"

    askpass = context.resources / "device" / "askpass-sshpass"
    if not askpass.is_file():
        raise WorkflowError(f"missing SSH askpass helper: {askpass}")

    host = os.environ.get("LITER8_SSH_HOST", "localhost")
    port = os.environ.get("LITER8_SSH_PORT", "2222")

    iproxy_proc, _ = _ensure_normal_boot_ssh(askpass, host, port)
    try:
        def _call_ssh(cmd: str) -> SshResult:
            r = _ssh_run(askpass, host, port, cmd, timeout=20.0)
            return SshResult(r.returncode, r.stdout, r.stderr)

        jbroot = resolve_roothide_jbroot(_call_ssh)

        if subcmd in {"status", "varclean", "rerandomize"}:
            has_helper = _ssh_run(askpass, host, port, "test -x /usr/local/bin/l8roothide", timeout=15.0)
            if has_helper.returncode != 0:
                raise WorkflowError(
                    "/usr/local/bin/l8roothide is missing on device; re-run fw provision --jb-mode roothide"
                )

        remote_cmd = _build_remote_command(
            subcmd, jbroot, arg1=arg1, arg2=arg2, check_only=check_only, reboot=reboot
        )
        res = _ssh_run(askpass, host, port, remote_cmd, timeout=120.0)
        out_text = res.stdout.decode("utf-8", errors="replace")
        err_text = res.stderr.decode("utf-8", errors="replace")
        if out_text:
            print(out_text, end="")
        if err_text:
            print(err_text, end="", flush=True)

        # `rerandomize --reboot` drops SSH (rc 255) when l8reboot restarts userspace.
        if subcmd == "rerandomize" and reboot and res.returncode in (0, 255):
            print("userspace reboot triggered after rerandomize (SSH disconnected as expected)")
            return
        if subcmd == "blacklist" and arg1 == "check" and res.returncode == 1:
            print(f"not blacklisted: {arg2}")
            raise WorkflowError(f"blacklist entry not matched: {arg2}")
        if res.returncode != 0:
            raise WorkflowError(f"device command failed with exit status {res.returncode}")
    finally:
        if iproxy_proc is not None:
            iproxy_proc.terminate()
            try:
                iproxy_proc.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                iproxy_proc.kill()


if __name__ == "__main__":
    main_guard(run_roothide)
