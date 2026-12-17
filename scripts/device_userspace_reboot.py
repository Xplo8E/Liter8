#!/usr/bin/env python3
"""Orchestrate an on-device semi-tethered userspace reboot over normal-boot SSH."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import os
import re
import shutil
import subprocess
import time
from collections.abc import Callable
from pathlib import Path

from liter8_workflow import (
    HOMEBREW_BINARY_DIRECTORIES,
    Context,
    WorkflowError,
    main_guard,
)


SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
DEFAULT_POLL_INTERVAL = 5.0
DEFAULT_POLL_TIMEOUT = 600.0
SSH_CONNECT_TIMEOUT = 5
SSH_COMMAND_TIMEOUT = 30.0
IPROXY_SETTLE_SECONDS = 2.0

L8REBOOT_BIN = "/usr/local/bin/l8reboot"
L8REBOOT_SHA_PATH = "/private/var/root/.liter8/l8reboot.sha256"
L8REBOOT_WRAPPER = "/var/jb/usr/bin/l8reboot"
JBBOOT_LOG_PATH = "/var/mobile/jbboot.log"
JBBOOT_START_LINE = "=== jbboot start ==="
AUTOENABLE_MARKER = "/var/jb/.lhook_autoenable"

# Dropbear's configured root password; never print or include in errors/logs.
_DROPBEAR_PASSWORD = "alpine"


@dataclass(frozen=True)
class SshResult:
    """Result of one remote command invocation."""

    returncode: int
    stdout: bytes
    stderr: bytes = b""


class _SshTimeoutError(WorkflowError):
    """Internal marker so polling can treat a single SSH hang as unreachable."""


def _scrub_secret(text: str) -> str:
    return text.replace(_DROPBEAR_PASSWORD, "<redacted>")


def _decode_error_detail(result: SshResult) -> str:
    raw = result.stderr or result.stdout
    if not raw:
        return ""
    text = raw.decode("utf-8", errors="replace").strip()
    if not text:
        return ""
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    return _scrub_secret(" | ".join(lines[:3]))


def _validate_ssh_target(host: str, port: str) -> None:
    if not host or host.startswith("-") or any(ch.isspace() or ord(ch) < 32 for ch in host):
        raise WorkflowError(f"invalid SSH host: {host!r}")
    if not re.fullmatch(r"[0-9]+", port) or not (1 <= int(port) <= 65535):
        raise WorkflowError(f"invalid SSH port: {port!r}")


def build_ssh_command(askpass: Path, host: str, port: str, remote_command: str) -> list[str]:
    """Build the askpass-sshpass + Dropbear SSH argument vector."""
    return [
        str(askpass),
        "-p",
        _DROPBEAR_PASSWORD,
        "ssh",
        "-p",
        port,
        "-o",
        "StrictHostKeyChecking=no",
        "-o",
        "UserKnownHostsFile=/dev/null",
        "-o",
        "LogLevel=ERROR",
        "-o",
        f"ConnectTimeout={SSH_CONNECT_TIMEOUT}",
        "-o",
        "HostKeyAlgorithms=+ecdsa-sha2-nistp521",
        "-o",
        "Ciphers=+aes128-ctr",
        f"root@{host}",
        remote_command,
    ]


def _invoke_ssh(
    askpass: Path,
    host: str,
    port: str,
    remote_command: str,
    *,
    command_timeout: float = SSH_COMMAND_TIMEOUT,
) -> SshResult:
    command = build_ssh_command(askpass, host, port, remote_command)
    try:
        completed = subprocess.run(
            command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=command_timeout,
        )
    except subprocess.TimeoutExpired:
        raise _SshTimeoutError(
            f"SSH command timed out after {command_timeout:.0f}s: {remote_command}"
        ) from None
    except OSError as error:
        detail = _scrub_secret(error.strerror or type(error).__name__)
        raise WorkflowError(
            f"failed to execute SSH command ({remote_command}): {detail}"
        ) from None
    return SshResult(
        returncode=completed.returncode,
        stdout=completed.stdout,
        stderr=completed.stderr,
    )


def _find_iproxy() -> str | None:
    directories = [
        directory
        for directory in (os.environ.get("PATH") or "").split(os.pathsep)
        if directory
    ]
    search_path = os.pathsep.join(
        dict.fromkeys([*directories, *HOMEBREW_BINARY_DIRECTORIES])
    )
    return shutil.which("iproxy", path=search_path)


def _start_iproxy(
    iproxy_starter: Callable[[], subprocess.Popen[bytes]] | None = None,
) -> subprocess.Popen[bytes]:
    if iproxy_starter is not None:
        return iproxy_starter()
    iproxy_bin = _find_iproxy()
    if not iproxy_bin:
        raise WorkflowError("iproxy not found (brew install libimobiledevice)")
    try:
        return subprocess.Popen(
            [iproxy_bin, "2222:22"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    except OSError as error:
        detail = _scrub_secret(error.strerror or type(error).__name__)
        raise WorkflowError(f"failed to start iproxy: {detail}") from None


def _stop_iproxy(process: subprocess.Popen[bytes] | None) -> None:
    if process is None:
        return
    try:
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                try:
                    process.wait(timeout=5)
                except (OSError, subprocess.TimeoutExpired):
                    pass
        else:
            process.wait()
    except ProcessLookupError:
        try:
            process.wait(timeout=5)
        except (OSError, subprocess.TimeoutExpired):
            pass
    except OSError:
        pass


def _require_normal_boot(
    call_ssh: Callable[[str], SshResult],
    *,
    host: str,
    port: str,
    phase: str,
) -> None:
    mounts = call_ssh("/sbin/mount")
    if mounts.returncode != 0:
        detail = _decode_error_detail(mounts)
        suffix = f": {detail}" if detail else ""
        raise WorkflowError(
            f"SSH /sbin/mount failed on root@{host}:{port} {phase} "
            f"(exit {mounts.returncode}){suffix}"
        )
    output = mounts.stdout.decode("utf-8", errors="replace")
    if "md0 on /" in output:
        raise WorkflowError(
            "device appears to be in SSHRD (md0 on /); "
            "userspace-reboot requires a normal-boot iOS session"
        )


def _parse_l8reboot_status(result: SshResult) -> tuple[bool, list[str], str]:
    text = result.stdout.decode("utf-8", errors="replace")
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    first_line = lines[0] if lines else ""
    if result.returncode == 0 and first_line == "JAILBROKEN":
        return True, lines, ""
    detail = _decode_error_detail(result)
    suffix = f": {detail}" if detail else ""
    status_summary = _scrub_secret(first_line) or "empty"
    reason = (
        f"{L8REBOOT_BIN} status check failed "
        f"(exit {result.returncode}, status={status_summary}){suffix}"
    )
    return False, lines, reason


def _check_l8reboot_status(call_ssh: Callable[[str], SshResult]) -> list[str]:
    result = call_ssh(f"{L8REBOOT_BIN} status")
    ok, lines, reason = _parse_l8reboot_status(result)
    if not ok:
        raise WorkflowError(reason)
    return lines


def _read_pinned_sha256(call_ssh: Callable[[str], SshResult]) -> str:
    result = call_ssh(
        f"test -f {L8REBOOT_SHA_PATH} && test ! -L {L8REBOOT_SHA_PATH} "
        f"&& test -r {L8REBOOT_SHA_PATH} && cat {L8REBOOT_SHA_PATH}"
    )
    if result.returncode != 0:
        detail = _decode_error_detail(result)
        suffix = f": {detail}" if detail else ""
        raise WorkflowError(
            f"{L8REBOOT_SHA_PATH} is missing or unreadable on device "
            f"(run fw provision first){suffix}"
        )
    try:
        text = result.stdout.decode("utf-8")
    except UnicodeDecodeError:
        raise WorkflowError(f"{L8REBOOT_SHA_PATH} is malformed (non-UTF-8 content)") from None
    lines = text.splitlines()
    if len(lines) != 1 or SHA256_RE.fullmatch(lines[0]) is None:
        raise WorkflowError(
            f"{L8REBOOT_SHA_PATH} is malformed; expected a single 64-lowercase-hex SHA-256 digest"
        )
    return lines[0]


def _verify_l8reboot_binary(call_ssh: Callable[[str], SshResult], expected_sha256: str) -> str:
    result = call_ssh(f"cat {L8REBOOT_BIN}")
    if result.returncode != 0:
        detail = _decode_error_detail(result)
        suffix = f": {detail}" if detail else ""
        raise WorkflowError(
            f"failed to read {L8REBOOT_BIN} over SSH (exit {result.returncode}){suffix}"
        )
    if not result.stdout:
        raise WorkflowError(f"{L8REBOOT_BIN} readback over SSH was empty")
    actual_sha256 = hashlib.sha256(result.stdout).hexdigest()
    if actual_sha256 != expected_sha256:
        raise WorkflowError(
            f"{L8REBOOT_BIN} SHA-256 mismatch: expected {expected_sha256}, got {actual_sha256}"
        )
    return actual_sha256


def _read_jbboot_starts(call_ssh: Callable[[str], SshResult]) -> tuple[int | None, str]:
    try:
        result = call_ssh(f"if [ -f {JBBOOT_LOG_PATH} ]; then cat {JBBOOT_LOG_PATH}; fi")
    except _SshTimeoutError:
        return None, f"Dropbear SSH timed out reading {JBBOOT_LOG_PATH}"
    if result.returncode != 0:
        detail = _decode_error_detail(result)
        suffix = f": {detail}" if detail else ""
        return None, f"failed to read {JBBOOT_LOG_PATH} (exit {result.returncode}){suffix}"
    text = result.stdout.decode("utf-8", errors="replace")
    count = sum(1 for line in text.splitlines() if line.strip() == JBBOOT_START_LINE)
    return count, ""


def _count_jbboot_starts(call_ssh: Callable[[str], SshResult]) -> int:
    count, reason = _read_jbboot_starts(call_ssh)
    if count is None:
        raise WorkflowError(reason)
    return count


def _has_autoenable_marker(call_ssh: Callable[[str], SshResult]) -> bool:
    result = call_ssh(f"test -f {AUTOENABLE_MARKER}")
    if result.returncode == 0:
        return True
    if result.returncode == 1:
        return False
    detail = _decode_error_detail(result)
    suffix = f": {detail}" if detail else ""
    raise WorkflowError(
        f"failed to check {AUTOENABLE_MARKER} (exit {result.returncode}){suffix}"
    )


def userspace_reboot(
    context: Context,
    *,
    check_only: bool = False,
    host: str | None = None,
    port: str | None = None,
    ssh_runner: Callable[[str], SshResult] | None = None,
    iproxy_starter: Callable[[], subprocess.Popen[bytes]] | None = None,
    poll_interval: float = DEFAULT_POLL_INTERVAL,
    timeout: float = DEFAULT_POLL_TIMEOUT,
    sleep_fn: Callable[[float], None] | None = None,
    monotonic_fn: Callable[[], float] | None = None,
) -> None:
    """Verify readiness and (unless `check_only`) trigger + verify an on-device userspace reboot."""
    if poll_interval <= 0:
        raise ValueError(f"poll_interval must be positive, got {poll_interval}")
    if timeout < 0:
        raise ValueError(f"timeout must be non-negative, got {timeout}")

    target_host = host or os.environ.get("LITER8_SSH_HOST") or "localhost"
    target_port = port or os.environ.get("LITER8_SSH_PORT") or "2222"
    _validate_ssh_target(target_host, target_port)

    askpass = context.resources / "device/askpass-sshpass"
    if not askpass.is_file() or not os.access(askpass, os.X_OK):
        raise WorkflowError(f"SSH askpass helper is missing or not executable: {askpass}")

    sleep = time.sleep if sleep_fn is None else sleep_fn
    monotonic = time.monotonic if monotonic_fn is None else monotonic_fn

    def call_ssh(remote_command: str) -> SshResult:
        if ssh_runner is not None:
            return ssh_runner(remote_command)
        return _invoke_ssh(askpass, target_host, target_port, remote_command)

    owned_iproxy: subprocess.Popen[bytes] | None = None
    try:
        try:
            probe = call_ssh("exit 0")
            probe_failed = probe.returncode != 0
        except _SshTimeoutError:
            probe_failed = True

        if probe_failed:
            if target_host != "localhost" or target_port != "2222":
                raise WorkflowError(f"cannot reach root@{target_host} on port {target_port}")
            owned_iproxy = _start_iproxy(iproxy_starter)
            sleep(IPROXY_SETTLE_SECONDS)

        _require_normal_boot(
            call_ssh,
            host=target_host,
            port=target_port,
            phase="before userspace reboot",
        )

        # Preflight 1: /usr/local/bin/l8reboot exists and is executable.
        bin_check = call_ssh(f"test -x {L8REBOOT_BIN}")
        if bin_check.returncode != 0:
            raise WorkflowError(
                f"{L8REBOOT_BIN} is missing or not executable on device (run fw provision first)"
            )

        # Preflight 2: /private/var/root/.liter8/l8reboot.sha256 exists and holds 64-hex SHA-256.
        expected_sha256 = _read_pinned_sha256(call_ssh)

        # Preflight 3: read back /usr/local/bin/l8reboot and verify SHA-256 on the host.
        actual_sha256 = _verify_l8reboot_binary(call_ssh, expected_sha256)

        # Preflight 4: /var/jb/usr/bin/l8reboot exists and is executable.
        wrapper_check = call_ssh(f"test -x {L8REBOOT_WRAPPER}")
        if wrapper_check.returncode != 0:
            raise WorkflowError(
                f"{L8REBOOT_WRAPPER} is missing or not executable on device (run fw finalize first)"
            )

        # Preflight 5: /usr/local/bin/l8reboot status exits 0 with first line JAILBROKEN.
        status_lines = _check_l8reboot_status(call_ssh)

        if check_only:
            print(f"[+] normal-boot SSH verified on root@{target_host}:{target_port}", flush=True)
            print(
                f"[+] {L8REBOOT_BIN} present, executable, and matches pinned SHA-256 ({actual_sha256})",
                flush=True,
            )
            print(f"[+] {L8REBOOT_WRAPPER} present and executable", flush=True)
            print(f"[+] {L8REBOOT_BIN} status: {' | '.join(status_lines)}", flush=True)
            print(
                "[=] --check verifies userspace-reboot readiness only and does NOT prove "
                "hardware reboot3 execution",
                flush=True,
            )
            return

        pre_jbboot_count = _count_jbboot_starts(call_ssh)
        pre_autoenable = _has_autoenable_marker(call_ssh)

        print(f"[*] triggering userspace reboot via {L8REBOOT_BIN}", flush=True)
        try:
            trigger = call_ssh(L8REBOOT_BIN)
        except _SshTimeoutError:
            trigger = None
        if trigger is not None and trigger.returncode not in (0, 255):
            detail = _decode_error_detail(trigger)
            suffix = f": {detail}" if detail else ""
            raise WorkflowError(
                f"{L8REBOOT_BIN} refused userspace reboot (exit {trigger.returncode}){suffix}"
            )

        print(
            f"[*] waiting for Dropbear SSH on root@{target_host}:{target_port} "
            f"(poll={poll_interval:.1f}s, timeout={timeout:.0f}s)",
            flush=True,
        )
        deadline = monotonic() + timeout
        last_reason = "Dropbear unreachable"
        while True:
            remaining = deadline - monotonic()
            if remaining <= 0:
                raise WorkflowError(
                    f"timed out after {timeout:.0f}s waiting for post-userspace-reboot "
                    f"verification ({last_reason})"
                )
            sleep(min(poll_interval, remaining))
            if owned_iproxy is not None and owned_iproxy.poll() is not None:
                _stop_iproxy(owned_iproxy)
                owned_iproxy = _start_iproxy(iproxy_starter)
                settle = min(IPROXY_SETTLE_SECONDS, max(0.0, deadline - monotonic()))
                if settle > 0:
                    sleep(settle)

            try:
                mount_probe = call_ssh("/sbin/mount")
            except _SshTimeoutError:
                last_reason = "Dropbear SSH timed out during /sbin/mount"
                continue
            if mount_probe.returncode != 0:
                detail = _decode_error_detail(mount_probe)
                suffix = f": {detail}" if detail else ""
                last_reason = (
                    f"Dropbear unreachable (/sbin/mount exit {mount_probe.returncode}{suffix})"
                )
                continue
            mounts_out = mount_probe.stdout.decode("utf-8", errors="replace")
            if "md0 on /" in mounts_out:
                raise WorkflowError(
                    "device appears to be in SSHRD (md0 on /) after userspace reboot; "
                    "expected a normal-boot iOS session"
                )

            try:
                status_result = call_ssh(f"{L8REBOOT_BIN} status")
            except _SshTimeoutError:
                last_reason = f"Dropbear SSH timed out during {L8REBOOT_BIN} status"
                continue
            status_ok, post_status_lines, status_reason = _parse_l8reboot_status(status_result)
            if not status_ok:
                first_line = post_status_lines[0] if post_status_lines else ""
                if status_result.returncode == 1 and first_line == "NOT_JAILBROKEN":
                    raise WorkflowError(status_reason)
                last_reason = status_reason
                continue

            post_jbboot_count, jbboot_err = _read_jbboot_starts(call_ssh)
            if post_jbboot_count is None:
                last_reason = jbboot_err
                continue
            if post_jbboot_count <= pre_jbboot_count:
                last_reason = (
                    f"jbboot.log start count did not increment "
                    f"(before={pre_jbboot_count}, after={post_jbboot_count})"
                )
                continue

            try:
                ps_result = call_ssh("/bin/ps aux")
            except _SshTimeoutError:
                last_reason = "Dropbear SSH timed out during /bin/ps aux"
                continue
            if ps_result.returncode != 0:
                detail = _decode_error_detail(ps_result)
                suffix = f": {detail}" if detail else ""
                last_reason = (
                    f"failed to list device processes (exit {ps_result.returncode}){suffix}"
                )
                continue
            ps_text = ps_result.stdout.decode("utf-8", errors="replace")
            if "pfwatch" not in ps_text:
                last_reason = "pfwatch is not running"
                continue

            break

        post_autoenable = _has_autoenable_marker(call_ssh)

        print(f"[+] normal-boot SSH returned on root@{target_host}:{target_port}", flush=True)
        print(f"[+] {L8REBOOT_BIN} status: {' | '.join(post_status_lines)}", flush=True)
        print(
            f"[+] {JBBOOT_LOG_PATH} start count incremented: {pre_jbboot_count} -> {post_jbboot_count}",
            flush=True,
        )
        print("[+] pfwatch is running", flush=True)
        if post_autoenable:
            print(
                f"[+] {AUTOENABLE_MARKER} is present (l8boot will re-enable tweak injection "
                "after SpringBoard settles)",
                flush=True,
            )
        else:
            print(
                f"[=] {AUTOENABLE_MARKER} is absent (pre-reboot="
                f"{'present' if pre_autoenable else 'absent'}); "
                "tweak injection stays off until `lhookctl enable`",
                flush=True,
            )
        print("[+] userspace reboot complete", flush=True)
    finally:
        _stop_iproxy(owned_iproxy)


def main() -> None:
    action = os.environ.get("LITER8_FW_ACTION")
    if action != "userspace-reboot":
        raise WorkflowError(f"unexpected userspace reboot action: {action!r}")
    check_only = os.environ.get("LITER8_CHECK_ONLY") == "1"
    context = Context.load()
    userspace_reboot(context, check_only=check_only)


if __name__ == "__main__":
    main_guard(main)
