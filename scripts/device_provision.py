#!/usr/bin/env python3
"""Run the proven bootstrap/JB provisioning scripts from Liter8 resources."""

from __future__ import annotations

import json
import os
import shutil
from collections.abc import Mapping
from pathlib import Path

from liter8_workflow import Context, WorkflowError, main_guard, run, sha256_file
from rootfs import STATE_SCHEMA, validate_rootfs


BOOTSTRAP_SHA256 = "8354c3aa1ecdad8ebc47d9a76dfca6f830a2b757278068bd33b98bf1d638a9cb"
ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"
SSHRD_PAYLOAD_SHA256 = "ddfa230acd2789c7e61ddb0d2ec3df9a6c741f2ddcab58fc1a826d278be1d74d"
OSLOG_SHA256 = "b15e0091dbf9d4276a2159d1f8f912425411c0b1516e8f0df873364ce909bbeb"
VALID_JB_MODES = frozenset({"rootless", "roothide"})
VALID_PKG_MANAGERS = frozenset({"sileo", "irisin", "both"})


def resolve_jb_mode(environment: Mapping[str, str] | None = None) -> str:
    """Validate and return the requested jailbreak layout mode."""
    env = os.environ if environment is None else environment
    if "LITER8_JB_MODE" not in env:
        return "rootless"
    mode = env["LITER8_JB_MODE"]
    if mode not in VALID_JB_MODES:
        raise WorkflowError(
            f"unsupported LITER8_JB_MODE={mode!r}; expected 'rootless' or 'roothide'"
        )
    return mode


def resolve_pkg_manager(environment: Mapping[str, str] | None = None) -> str:
    """Validate and return the requested package manager selection."""
    env = os.environ if environment is None else environment
    if "LITER8_PKG_MANAGER" not in env:
        return "sileo"
    pkg_manager = env["LITER8_PKG_MANAGER"]
    if pkg_manager not in VALID_PKG_MANAGERS:
        raise WorkflowError(
            f"unsupported LITER8_PKG_MANAGER={pkg_manager!r}; expected 'sileo', 'irisin', or 'both'"
        )
    return pkg_manager


def _verify_roothide_bootstrap_if_present(path: Path, *, label: str) -> None:
    """Verify a bundled or staged RootHide bootstrap archive when present.

    OwnGoal Stripe tracks the latest release without a hardcoded version or
    digest pin. Absence is allowed (install_bootstrap.sh fetches the latest
    archive over HTTPS on demand), while any present file must be a regular
    non-empty zstd archive (broken symlinks fail closed). Operators who want a
    reproducible run may set LITER8_ROOTHIDE_BOOTSTRAP_SHA256.
    """
    if not (path.exists() or path.is_symlink()):
        return
    if not path.is_file() or path.is_symlink():
        raise WorkflowError(f"{label} must be a regular zstd archive")
    try:
        with path.open("rb") as stream:
            magic = stream.read(4)
    except OSError as exc:
        raise WorkflowError(f"{label} could not be read: {exc}") from exc
    if magic != ZSTD_MAGIC:
        raise WorkflowError(f"{label} is not a valid zstd archive")
    pinned = os.environ.get("LITER8_ROOTHIDE_BOOTSTRAP_SHA256", "").strip().lower()
    if pinned:
        if len(pinned) != 64 or any(c not in "0123456789abcdef" for c in pinned):
            raise WorkflowError(
                "LITER8_ROOTHIDE_BOOTSTRAP_SHA256 must be a 64-character hex digest"
            )
        if sha256_file(path) != pinned:
            raise WorkflowError(f"{label} failed its SHA-256 check")



def prepare_runtime(context: Context, *, jb_mode: str | None = None) -> Path:
    """Create a persistent mutable copy while keeping installed resources clean."""
    mode = (
        resolve_jb_mode(os.environ)
        if jb_mode is None
        else resolve_jb_mode({"LITER8_JB_MODE": jb_mode})
    )
    source = context.resources / "device"
    if not source.is_dir():
        raise WorkflowError(f"device workflow resources are missing: {source}")
    if mode == "rootless":
        bootstrap = source / "bootstrap_1900.tar.zst"
        if not bootstrap.is_file() or sha256_file(bootstrap) != BOOTSTRAP_SHA256:
            raise WorkflowError("bundled bootstrap archive failed its SHA-256 check")
    else:
        _verify_roothide_bootstrap_if_present(
            source / "bootstrap_roothide_1900.tar.zst",
            label="roothide bootstrap archive",
        )

    root = context.state / "device-runtime"
    workflow = root / "workflow"
    workflow.mkdir(parents=True, exist_ok=True)

    # Ignore locally built products and ephemeral .work scratch trees (e.g.
    # .work/irisin/.jbroot) when refreshing reviewed sources. A check after
    # provisioning must compare the device against products just built in this
    # runtime, not older ignored files in the source tree.
    generated = {
        ".": {"payload"},
        "photoforce": {"pfruntimeprobe", "pfwatch"},
        "ddiwatch": {"ddiwatch"},
        "boothelper": {"l8boot"},
        "launchdhook": {"lhook.dylib", "systemhook.dylib", "sbextissue", "lhookctl"},
        "pairingfix": {"l8pair.dylib"},
        "coreauthfix": {"l8coreauth.dylib"},
        "remotexpcfix": {"l8remotepairing.dylib"},
        "fdrfix": {"l8fdr.dylib", "l8radio"},
        "keychainprobe": {"l8keychain.dylib"},
        "wififix": {"l8wifi.dylib"},
        "localauthfix": {"l8localauth.dylib"},
        "personafix": {"l8persona.dylib"},
        "trustdfix": {"l8trustd.dylib"},
        "usermanagerfix": {"l8usermanager.dylib"},
        "hybrid27fix": {"l8hybrid27.dylib"},
    }

    def ignore_generated(directory: str, names: list[str]) -> set[str]:
        relative = Path(directory).relative_to(source).as_posix()
        ignored = generated.get(relative, set()).intersection(names)
        if ".work" in names:
            ignored.add(".work")
        return ignored

    shutil.copytree(
        source,
        workflow,
        dirs_exist_ok=True,
        ignore_dangling_symlinks=True,
        ignore=ignore_generated,
    )
    if mode == "roothide":
        _verify_roothide_bootstrap_if_present(
            workflow / "bootstrap_roothide_1900.tar.zst",
            label="staged roothide bootstrap archive",
        )

    tools = root / "tools"
    tools.mkdir(exist_ok=True)
    for source_tool in (context.resources / "tools").iterdir():
        if not source_tool.is_file() or source_tool.name == "README.md":
            continue
        destination = tools / source_tool.name
        destination.unlink(missing_ok=True)
        destination.symlink_to(source_tool)

    # The old provisioning scripts expect this reviewed archive beside them.
    ssh_payload = context.resources / "payloads/ssh.tar.gz"
    if not ssh_payload.is_file() or sha256_file(ssh_payload) != SSHRD_PAYLOAD_SHA256:
        raise WorkflowError("bundled SSHRD payload failed its SHA-256 check")
    runtime_payload = workflow / "ssh.tar.gz"
    runtime_payload.unlink(missing_ok=True)
    runtime_payload.symlink_to(ssh_payload)

    # The unified-log reader, beside the scripts that deploy it. It is a
    # device binary, so it must never be resolved from the mutable work
    # directory: the symlink points into the immutable resource directory.
    oslog_helper = context.resources / "payloads/oslog"
    if not oslog_helper.is_file() or sha256_file(oslog_helper) != OSLOG_SHA256:
        raise WorkflowError("bundled oslog helper failed its SHA-256 check")
    runtime_oslog = workflow / "oslog"
    runtime_oslog.unlink(missing_ok=True)
    runtime_oslog.symlink_to(oslog_helper)

    # Homebrew exposes GNU timeout as gtimeout on macOS. Give the proven shell
    # script the name it expects without modifying the host installation.
    timeout_link = tools / "timeout"
    if timeout_link.is_symlink() and not timeout_link.exists():
        timeout_link.unlink()
    if not timeout_link.exists():
        timeout = shutil.which("timeout") or shutil.which("gtimeout")
        if timeout:
            timeout_link.symlink_to(Path(timeout).resolve())
    return workflow


def execute(
    script: Path,
    *,
    check_only: bool,
    environment: dict[str, str],
    arguments: list[str] | None = None,
) -> None:
    command: list[object] = [script, *(arguments or [])]
    if check_only:
        command.append("--check")
    run(command, environment=environment)


def _require_reviewed_guards(environment: Mapping[str, str]) -> None:
    """Verify Swift exported all four reviewed rootfs/Setup identity guards."""
    required = (
        ("LITER8_LAUNCHD_SHA", "Liter8 did not provide the reviewed launchd identity"),
        ("LITER8_LAUNCHD_CACHE_SHA", "Liter8 did not provide the reviewed launchd cache identity"),
        ("LITER8_LAUNCHD_CACHE_DAEMONS", "Liter8 did not provide the reviewed launchd daemon count"),
        ("LITER8_SETUP_METHODS", "Liter8 did not provide the reviewed Setup method count"),
    )
    for name, message in required:
        value = environment.get(name)
        if not isinstance(value, str) or not value.strip():
            raise WorkflowError(message)


def prepared_rootfs(context: Context, environment: Mapping[str, str]) -> Path:
    """Resolve a deliberate override or the exact mount verified by Liter8."""
    _require_reviewed_guards(environment)

    if "IPSW_ROOT" in environment:
        explicit_rootfs = environment["IPSW_ROOT"]
        if not isinstance(explicit_rootfs, str) or not explicit_rootfs.strip():
            raise WorkflowError("IPSW_ROOT/--rootfs must not be empty")
        rootfs_path = Path(explicit_rootfs).resolve()
        validate_rootfs(context, rootfs_path, environment=environment)
        return rootfs_path

    state_path = context.state / "rootfs" / "rootfs.json"
    try:
        state = json.loads(state_path.read_text())
    except (OSError, ValueError) as error:
        raise WorkflowError(
            "verified root filesystem state is missing; run fw prepare-rootfs"
        ) from error
    if not isinstance(state, dict):
        raise WorkflowError(
            "verified root filesystem state is invalid; run fw prepare-rootfs"
        )
    if type(state.get("schema")) is not int or state.get("schema") != STATE_SCHEMA:
        raise WorkflowError(
            "root filesystem state schema is outdated or invalid; run fw prepare-rootfs"
        )

    expected_image = (context.state / "rootfs" / "OS.dmg").resolve()
    raw_image = state.get("image")
    if not isinstance(raw_image, str) or not raw_image:
        raise WorkflowError("root filesystem state names an unexpected decrypted image")
    recorded_image = Path(raw_image).resolve()
    expected_identity = {
        "profileID": context.profile_id,
        "productVersion": context.product_version,
        "build": context.build,
        "launchdSHA256": environment["LITER8_LAUNCHD_SHA"],
        "launchdCacheSHA256": environment["LITER8_LAUNCHD_CACHE_SHA"],
        "launchdCacheDaemonCount": environment["LITER8_LAUNCHD_CACHE_DAEMONS"],
        "setupControllerMethodCount": environment["LITER8_SETUP_METHODS"],
    }
    if any(state.get(key) != value for key, value in expected_identity.items()):
        raise WorkflowError("root filesystem state belongs to another firmware profile")
    if recorded_image != expected_image:
        raise WorkflowError("root filesystem state names an unexpected decrypted image")

    mountpoint = state.get("mountpoint")
    if not isinstance(mountpoint, str) or not mountpoint.startswith("/"):
        raise WorkflowError("root filesystem state has no valid mountpoint")
    return Path(mountpoint).resolve()


def provision() -> None:
    context = Context.load()
    action = os.environ.get("LITER8_FW_ACTION")
    if action not in {"bootstrap", "provision", "finalize", "setup-shell", "setup-debugger"}:
        raise WorkflowError(f"unexpected provisioning action: {action}")
    check_only = os.environ.get("LITER8_CHECK_ONLY") == "1"
    environment = dict(os.environ)
    jb_mode = resolve_jb_mode(environment)
    pkg_manager = resolve_pkg_manager(environment)
    environment["LITER8_JB_MODE"] = jb_mode
    environment["LITER8_PKG_MANAGER"] = pkg_manager

    if action == "provision":
        # Swift owns firmware selection and exports the reviewed guards from the
        # exact IPSW workflow profile. Python must never guess them from a filename.
        _require_reviewed_guards(environment)

        # --rootfs remains an explicit research override.  Normally prepare-rootfs
        # records the path selected by macOS Disk Arbitration; that /Volumes path
        # is dynamic and must not be reconstructed from the work directory.
        rootfs = prepared_rootfs(context, environment)
        environment["IPSW_ROOT"] = str(rootfs)
        if not check_only and (
            not (rootfs / "sbin/launchd").is_file()
            or not (rootfs / "System/Library/xpc/launchd.plist").is_file()
        ):
            raise WorkflowError(
                f"mounted root filesystem is missing at {rootfs}; "
                "run fw prepare-rootfs or pass --rootfs <directory>"
            )

    workflow = prepare_runtime(context)
    environment["PATH"] = f"{workflow.parent / 'tools'}:{environment.get('PATH', '')}"

    if action == "bootstrap":
        execute(workflow / "install_bootstrap.sh", check_only=check_only, environment=environment)
        return

    if action == "setup-shell":
        execute(workflow / "setup_shell.sh", check_only=check_only, environment=environment)
        return

    # Optional, and kept out of finalize: it installs a 53 MB debugger that
    # nothing in the boot or bootstrap path needs. The payloads come from
    # fetch_payloads.sh on the Mac, so the device needs no network.
    if action == "setup-debugger":
        execute(
            workflow / "fetch_payloads.sh",
            check_only=False,
            environment=environment,
            arguments=["debugserver", "trollstore"],
        )
        execute(workflow / "setup_debugger.sh", check_only=check_only, environment=environment)
        return

    if action == "finalize":
        # Swift owns firmware selection and exports this value from the exact
        # workflow profile. The script fails closed on a missing or other
        # value rather than guessing a default.
        if environment.get("LITER8_ENABLE_ASSISTIVE_TOUCH") not in {"0", "1"}:
            raise WorkflowError(
                "LITER8_ENABLE_ASSISTIVE_TOUCH must be 0 or 1 and is set by Swift"
            )
        execute(workflow / "finalize.sh", check_only=check_only, environment=environment)
        return

    if check_only:
        execute(workflow / "install_dropbear.sh", check_only=True, environment=environment)
        execute(workflow / "sshrd_provision.sh", check_only=True, environment=environment)
        return

    # Build/download reproducible payloads before entering the SSHRD mutation
    # phase. The script pins upstream versions and verifies complete hashes.
    execute(workflow / "fetch_payloads.sh", check_only=False, environment=environment)
    execute(workflow / "install_dropbear.sh", check_only=False, environment=environment)
    execute(workflow / "sshrd_provision.sh", check_only=False, environment=environment)


if __name__ == "__main__":
    main_guard(provision)
