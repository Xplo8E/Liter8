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
from pathlib import Path, PurePosixPath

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
PFWATCH_BIN = "/usr/local/bin/pfwatch"
JBBOOT_LOG_PATH = "/var/mobile/jbboot.log"
JBBOOT_LOG_MAX_BYTES = 4 * 1024 * 1024
JBBOOT_LOG_READ_COMMAND = (
    f"if [ -L {JBBOOT_LOG_PATH} ]; then echo 'SYMLINK' >&2; exit 2; fi; "
    f"if [ -f {JBBOOT_LOG_PATH} ]; then "
    f"set -- $(/bin/ls -ln {JBBOOT_LOG_PATH}) && "
    f"case \"${{5:-}}\" in ''|*[!0-9]*) echo \"BAD_SIZE:${{5:-}}\" >&2; exit 2;; esac && "
    f"if [ \"$5\" -gt {JBBOOT_LOG_MAX_BYTES} ]; then echo \"TOO_LARGE:$5\" >&2; exit 2; fi && "
    f"/bin/cat {JBBOOT_LOG_PATH}; fi"
)
JBBOOT_START_LINE = "=== jbboot start ==="
AUTOENABLE_MARKER = "/var/jb/.lhook_autoenable"
_PS_TIME_RE = re.compile(r"^\d+:\d{2}(?:\.\d+)?$")

VALID_JB_MODES = frozenset({"rootless", "roothide"})
ROOTHIDE_APPS_DIR = "/private/var/containers/Bundle/Application"
ROOTHIDE_REQUIRED_UID = "0"
JBROOT_NAME_RE = re.compile(r"^\.jbroot-([0-9A-F]{16})$")
ROOTHIDE_PROBE_COMMAND = (
    "if [ -e /var/jb ] || [ -L /var/jb ]; then echo CONFLICT:/var/jb; exit 0; fi; "
    "if [ -e /private/var/jb ] || [ -L /private/var/jb ]; then echo CONFLICT:/private/var/jb; exit 0; fi; "
    f"if [ ! -d {ROOTHIDE_APPS_DIR} ] || [ -L {ROOTHIDE_APPS_DIR} ]; then "
    "echo NO_APPS_DIR; exit 0; fi; "
    f"for p in {ROOTHIDE_APPS_DIR}/.jbroot-*; do "
    "[ -e \"$p\" ] || [ -L \"$p\" ] || continue; "
    "if [ -L \"$p\" ]; then echo \"SYMLINK:$p\"; "
    "elif [ -d \"$p\" ]; then "
    "ls_out=$(/bin/ls -ldn \"$p\" 2>/dev/null) || { echo \"STAT_ERR:$p\"; continue; }; "
    "set -- $ls_out; echo \"DIR:${3:-}:$p\"; "
    "else echo \"OTHER:$p\"; fi; "
    "done"
)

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


def _is_pfwatch_running(ps_text: str) -> bool:
    """Return True iff /bin/ps aux lists an active /usr/local/bin/pfwatch executable."""
    for raw_line in ps_text.splitlines():
        parts = raw_line.split()
        if not parts or parts[0] == "USER":
            continue
        cmd_token: str | None = None
        # Standard BSD/Darwin `ps aux` has a TIME column (e.g. 0:00.12) immediately
        # before COMMAND, regardless of whether STARTED spans 1 or 2 whitespace fields.
        for idx in range(4, len(parts) - 1):
            if _PS_TIME_RE.fullmatch(parts[idx]):
                cmd_token = parts[idx + 1]
                break
        if cmd_token is None and len(parts) >= 5 and parts[1].isdigit():
            # Compact format fallback: USER PID %CPU %MEM COMMAND
            cmd_token = parts[4]
        if cmd_token == PFWATCH_BIN:
            return True
    return False


def _read_jbboot_starts(call_ssh: Callable[[str], SshResult]) -> tuple[int | None, str]:
    try:
        result = call_ssh(JBBOOT_LOG_READ_COMMAND)
    except _SshTimeoutError:
        return None, f"Dropbear SSH timed out reading {JBBOOT_LOG_PATH}"
    if result.returncode != 0:
        detail = _decode_error_detail(result)
        suffix = f": {detail}" if detail else ""
        return None, f"failed to read {JBBOOT_LOG_PATH} (exit {result.returncode}){suffix}"
    if len(result.stdout) > JBBOOT_LOG_MAX_BYTES:
        return None, f"{JBBOOT_LOG_PATH} exceeds {JBBOOT_LOG_MAX_BYTES} byte read limit"
    text = result.stdout.decode("utf-8", errors="replace")
    count = sum(1 for line in text.splitlines() if line.strip() == JBBOOT_START_LINE)
    return count, ""


def _count_jbboot_starts(call_ssh: Callable[[str], SshResult]) -> int:
    count, reason = _read_jbboot_starts(call_ssh)
    if count is None:
        raise WorkflowError(reason)
    return count


def validate_jb_mode(jb_mode: str | None = None) -> str:
    """Validate and return the requested jailbreak layout mode ('rootless' or 'roothide')."""
    if jb_mode is None:
        if "LITER8_JB_MODE" not in os.environ:
            return "rootless"
        raw = os.environ["LITER8_JB_MODE"]
    else:
        raw = jb_mode
    if raw not in VALID_JB_MODES:
        raise WorkflowError(
            f"unsupported LITER8_JB_MODE={raw!r}; expected 'rootless' or 'roothide'"
        )
    return raw


def jbrand_checksum(value: int) -> int:
    """Compute the upstream libroothide 8-bit XOR checksum of bytes 1..7."""
    return (
        (value >> 8)
        ^ (value >> 16)
        ^ (value >> 24)
        ^ (value >> 32)
        ^ (value >> 40)
        ^ (value >> 48)
        ^ (value >> 56)
    ) & 0xFF


def is_valid_jbrand(value: int) -> bool:
    """Return True iff value is a non-zero 64-bit jbrand passing the XOR checksum."""
    if value <= 0 or value > 0xFFFFFFFFFFFFFFFF:
        return False
    return (value & 0xFF) == jbrand_checksum(value)


def is_valid_jbroot_name(name: str) -> bool:
    """Return True iff name is '.jbroot-<16-UPPERCASE-HEX>' with valid jbrand checksum."""
    match = JBROOT_NAME_RE.fullmatch(name)
    if match is None:
        return False
    return is_valid_jbrand(int(match.group(1), 16))


def resolve_roothide_jbroot(call_ssh: Callable[[str], SshResult]) -> str:
    """Discover and verify the unique RootHide .jbroot-<16HEX> directory over SSH."""
    result = call_ssh(ROOTHIDE_PROBE_COMMAND)
    if result.returncode != 0:
        detail = _decode_error_detail(result)
        suffix = f": {detail}" if detail else ""
        raise WorkflowError(
            f"failed to probe RootHide jbroot over SSH (exit {result.returncode}){suffix}"
        )
    text = result.stdout.decode("utf-8", errors="replace")
    candidates: list[str] = []
    for raw_line in text.splitlines():
        line = raw_line.rstrip("\r")
        if not line:
            continue
        if line.startswith("CONFLICT:"):
            conflict_path = line.split(":", 1)[1]
            raise WorkflowError(
                f"RootHide mode refuses mixed rootless state: {conflict_path} exists on device"
            )
        if line == "NO_APPS_DIR":
            raise WorkflowError(
                f"RootHide applications directory is missing or invalid: {ROOTHIDE_APPS_DIR}"
            )
        if line.startswith("SYMLINK:"):
            symlink_path = line.split(":", 1)[1]
            raise WorkflowError(
                f"RootHide jbroot must not be a symbolic link: {symlink_path}"
            )
        if line.startswith("OTHER:"):
            other_path = line.split(":", 1)[1]
            raise WorkflowError(
                f"RootHide jbroot entry is not a directory: {other_path}"
            )
        if line.startswith("STAT_ERR:"):
            err_path = line.split(":", 1)[1]
            raise WorkflowError(
                f"failed to inspect RootHide jbroot entry: {err_path}"
            )
        if line.startswith("DIR:"):
            parts = line.split(":", 2)
            if len(parts) != 3:
                raise WorkflowError(
                    f"unexpected RootHide probe output: {_scrub_secret(line)!r}"
                )
            _, uid, entry_path = parts
            posix_path = PurePosixPath(entry_path)
            if posix_path.parent.as_posix() != ROOTHIDE_APPS_DIR:
                raise WorkflowError(
                    f"RootHide jbroot escaped {ROOTHIDE_APPS_DIR}: {entry_path}"
                )
            if not is_valid_jbroot_name(posix_path.name):
                raise WorkflowError(
                    "invalid RootHide jbroot directory name "
                    f"(expected .jbroot-<16-UPPERCASE-HEX> with valid XOR checksum): {posix_path.name}"
                )
            if uid != ROOTHIDE_REQUIRED_UID:
                raise WorkflowError(
                    f"RootHide jbroot directory is not root-owned (uid={uid!r}): {entry_path}"
                )
            candidates.append(entry_path)
            continue
        raise WorkflowError(
            f"unexpected RootHide probe output: {_scrub_secret(line)!r}"
        )

    if not candidates:
        raise WorkflowError(
            f"no valid RootHide .jbroot-<16HEX> directory found under {ROOTHIDE_APPS_DIR}"
        )
    if len(candidates) > 1:
        raise WorkflowError(
            f"multiple RootHide .jbroot-<16HEX> directories found under {ROOTHIDE_APPS_DIR}: "
            f"{', '.join(candidates)}"
        )
    return candidates[0]


def _has_autoenable_marker(
    call_ssh: Callable[[str], SshResult],
    marker_path: str = AUTOENABLE_MARKER,
) -> bool:
    result = call_ssh(f"test -f {marker_path}")
    if result.returncode == 0:
        return True
    if result.returncode == 1:
        return False
    detail = _decode_error_detail(result)
    suffix = f": {detail}" if detail else ""
    raise WorkflowError(
        f"failed to check {marker_path} (exit {result.returncode}){suffix}"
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
    jb_mode: str | None = None,
) -> None:
    """Verify readiness and (unless `check_only`) trigger + verify an on-device userspace reboot."""
    if poll_interval <= 0:
        raise ValueError(f"poll_interval must be positive, got {poll_interval}")
    if timeout < 0:
        raise ValueError(f"timeout must be non-negative, got {timeout}")
    mode = validate_jb_mode(jb_mode)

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
            if target_host not in ("localhost", "127.0.0.1") or target_port != "2222":
                raise WorkflowError(f"cannot reach root@{target_host} on port {target_port}")
            owned_iproxy = _start_iproxy(iproxy_starter)
            sleep(IPROXY_SETTLE_SECONDS)

        _require_normal_boot(
            call_ssh,
            host=target_host,
            port=target_port,
            phase="before userspace reboot",
        )

        if mode == "roothide":
            jbroot = resolve_roothide_jbroot(call_ssh)
            l8reboot_wrapper = f"{jbroot}/usr/bin/l8reboot"
            autoenable_marker = f"{jbroot}/.lhook_autoenable"
        else:
            jbroot = None
            l8reboot_wrapper = L8REBOOT_WRAPPER
            autoenable_marker = AUTOENABLE_MARKER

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

        # Preflight 4: <jbroot>/usr/bin/l8reboot exists and is executable.
        wrapper_check = call_ssh(f"test -x {l8reboot_wrapper}")
        if wrapper_check.returncode != 0:
            raise WorkflowError(
                f"{l8reboot_wrapper} is missing or not executable on device (run fw finalize first)"
            )

        # Preflight 5: /usr/local/bin/l8reboot status exits 0 with first line JAILBROKEN.
        status_lines = _check_l8reboot_status(call_ssh)

        if check_only:
            print(f"[+] normal-boot SSH verified on root@{target_host}:{target_port}", flush=True)
            if jbroot is not None:
                print(f"[+] RootHide jbroot verified: {jbroot}", flush=True)
            print(
                f"[+] {L8REBOOT_BIN} present, executable, and matches pinned SHA-256 ({actual_sha256})",
                flush=True,
            )
            print(f"[+] {l8reboot_wrapper} present and executable", flush=True)
            print(f"[+] {L8REBOOT_BIN} status: {' | '.join(status_lines)}", flush=True)
            print(
                "[=] --check verifies userspace-reboot readiness only and does NOT prove "
                "hardware reboot3 execution",
                flush=True,
            )
            return

        pre_jbboot_count = _count_jbboot_starts(call_ssh)
        pre_autoenable = _has_autoenable_marker(call_ssh, autoenable_marker)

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
            if not _is_pfwatch_running(ps_text):
                last_reason = "pfwatch is not running"
                continue

            break

        if mode == "roothide":
            post_jbroot = resolve_roothide_jbroot(call_ssh)
            if post_jbroot != jbroot:
                raise WorkflowError(
                    f"RootHide jbroot changed across userspace reboot: {jbroot} -> {post_jbroot}"
                )
        post_autoenable = _has_autoenable_marker(call_ssh, autoenable_marker)

        print(f"[+] normal-boot SSH returned on root@{target_host}:{target_port}", flush=True)
        if jbroot is not None:
            print(f"[+] RootHide jbroot verified: {jbroot}", flush=True)
        print(f"[+] {L8REBOOT_BIN} status: {' | '.join(post_status_lines)}", flush=True)
        print(
            f"[+] {JBBOOT_LOG_PATH} start count incremented: {pre_jbboot_count} -> {post_jbboot_count}",
            flush=True,
        )
        print("[+] pfwatch is running", flush=True)
        if post_autoenable:
            print(
                f"[+] {autoenable_marker} is present (l8boot will re-enable tweak injection "
                "after SpringBoard settles)",
                flush=True,
            )
        else:
            print(
                f"[=] {autoenable_marker} is absent (pre-reboot="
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
    jb_mode = validate_jb_mode()
    check_only = os.environ.get("LITER8_CHECK_ONLY") == "1"
    context = Context.load()
    userspace_reboot(context, check_only=check_only, jb_mode=jb_mode)


if __name__ == "__main__":
    main_guard(main)
