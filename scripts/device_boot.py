#!/usr/bin/env python3
"""Send a Liter8-generated normal or SSHRD boot chain to the device."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

from boot_artifacts import has_txm, selected_passthrough
from liter8_workflow import Context, WorkflowError, main_guard, run


# The order and pauses come from the beta-4 sequence that was reliable on the
# iPhone 11. Artifact names are Liter8's stable interface; source IPSW names
# remain selected from BuildManifest by the preceding get-boot/get-rd action.
FIRMWARE_SEQUENCE = [
    ("RestoreLogo.img4", "setpicture 0x1", 0),
    ("ANE.img4", "firmware", 0),
    ("AOP.img4", "firmware", 0),
    ("AVE.img4", "firmware", 1),
    ("SPTM.img4", "firmware", 3),
    ("TXM.img4", "firmware", 0),
    ("GFX.img4", "firmware", 0),
    ("ISP.img4", "firmware", 1),
    ("PMP.img4", "firmware", 0),
    ("StaticTrustCache.img4", "firmware", 0),
    ("RestoreTrustCache.img4", "firmware", 0),
    ("SIO.img4", "firmware", 0),
    ("WCH.img4", "firmware", 0),
]


def selected_firmware_sequence(
    components: dict[str, str], mode: str, *, static_trust_cache: bool = False,
    optional_firmware: frozenset[str] = frozenset()
) -> list[tuple[str, str, int]]:
    """Keep the established upload order, omitting firmware the profile calls optional."""
    available = {
        name for _, name, _ in
        selected_passthrough(components, mode, static_trust_cache=static_trust_cache,
                             optional_firmware=optional_firmware)
    }
    if has_txm(components, mode):
        available.add("TXM.img4")
    # SEP is uploaded separately after DeviceTree.
    return [entry for entry in FIRMWARE_SEQUENCE if entry[0] in available]


def firmware_sequence(context: Context, mode: str) -> list[tuple[str, str, int]]:
    return selected_firmware_sequence(
        context.components, mode,
        static_trust_cache=context.normal_boot_static_trust_cache,
        optional_firmware=context.optional_passthrough_firmware,
    )


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def require_executable(
    value: str | None, *, name: str, path_fallback: bool, missing: str = ""
) -> str:
    """Resolve a transport, preferring an explicit selection over the PATH."""
    if value:
        path = Path(value).expanduser().resolve()
        if path.is_file() and os.access(path, os.X_OK):
            return str(path)
        raise WorkflowError(f"{name} is not executable: {path}")
    if path_fallback:
        found = shutil.which(name)
        if found:
            return found
    raise WorkflowError(missing or f"{name} is required")


def validate_boot_set(context: Context, expected_mode: str) -> Path:
    """Reject stale, incomplete, wrong-profile, or wrong-mode Ramdisk output."""
    root = context.work / "Ramdisk"
    manifest_path = root / "liter8-boot.json"
    if not manifest_path.is_file():
        raise WorkflowError(
            f"Ramdisk has no Liter8 boot manifest; rerun fw get-{('rd' if expected_mode == 'restore' else 'boot')}"
        )
    document = json.loads(manifest_path.read_text())
    if document.get("schema") != 1:
        raise WorkflowError("unsupported Ramdisk boot manifest")
    if document.get("profileID") != context.profile_id:
        raise WorkflowError("Ramdisk artifacts belong to another firmware profile")
    if document.get("mode") != expected_mode:
        raise WorkflowError(
            f"Ramdisk contains {document.get('mode')} artifacts, expected {expected_mode}"
        )

    required = ["iBSS.raw", "iBEC.img4", "DeviceTree.img4", "SEP.img4", "Kernelcache.img4"]
    required += [name for name, _, _ in firmware_sequence(context, expected_mode)]
    if expected_mode == "restore":
        required.append("RestoreRamdisk.img4")
    records = document.get("artifacts", {})
    for name in required:
        path = root / name
        record = records.get(name)
        if not path.is_file() or not isinstance(record, dict):
            raise WorkflowError(f"boot artifact is missing: {name}")
        if path.stat().st_size != record.get("bytes") or sha256_file(path) != record.get("sha256"):
            raise WorkflowError(f"boot artifact changed after generation: {name}")
    return root


def send(irecovery: str, root: Path, name: str, command: str) -> None:
    """Upload one artifact, then run its load command."""
    print(f"  {name:<24} uploading", flush=True)
    run([irecovery, "-f", root / name])
    run([irecovery, "-c", command])
    print(f"  {name:<24} host commands finished", flush=True)


def _warn_if_host_tool_failed(returncode: int) -> None:
    if returncode:
        print(
            "warning: host tool reported an error. Device status is unverified.",
            file=sys.stderr,
            flush=True,
        )


def boot() -> None:
    context = Context.load()
    action = os.environ.get("LITER8_FW_ACTION") or ""
    mode = {"boot": "normal", "boot-rd": "restore"}.get(action)
    if mode is None:
        raise WorkflowError(f"unexpected device boot action: {action}")
    root = validate_boot_set(context, mode)

    # --irecovery still wins when given, so a non-standard build stays
    # selectable; the PATH copy is the default rather than the only option.
    irecovery = require_executable(
        os.environ.get("LITER8_IRECOVERY"),
        name="irecovery",
        path_fallback=True,
        missing=(
            "irecovery was not found on PATH.\n"
            "  install it with: brew install libirecovery\n"
            "  or pass the one you want: --irecovery /path/to/irecovery"
        ),
    )
    usbliter8ctl = require_executable(None, name="usbliter8ctl", path_fallback=True)

    print("[*] stage 1: raw iBSS through the RP2350 transport", flush=True)
    result = subprocess.run([usbliter8ctl, "boot", str(root / "iBSS.raw")])
    _warn_if_host_tool_failed(result.returncode)
    time.sleep(3)

    print("[*] stage 2: iBEC", flush=True)
    send(irecovery, root, "iBEC.img4", "go")
    time.sleep(2)

    print("[*] stage 3: display and firmware", flush=True)
    run([irecovery, "-c", "bgcolor 0 191 255"])
    for name, command, pause_after in firmware_sequence(context, mode):
        send(irecovery, root, name, command)
        if pause_after:
            time.sleep(pause_after)

    if mode == "restore":
        print("[*] stage 4: restore ramdisk", flush=True)
        send(irecovery, root, "RestoreRamdisk.img4", "ramdisk")

    print("[*] stage 5: DeviceTree, SEP and kernel", flush=True)
    time.sleep(2)
    send(irecovery, root, "DeviceTree.img4", "devicetree")
    send(irecovery, root, "SEP.img4", "rsepfirmware")
    print(f"  {'Kernelcache.img4':<24} uploading", flush=True)
    run([irecovery, "-f", root / "Kernelcache.img4"])

    # bootx normally tears down the recovery USB connection before irecovery
    # receives a reply. Report its status, but do not misclassify disconnect as
    # a failed boot.
    print("[*] stage 6: bootx", flush=True)
    result = subprocess.run([irecovery, "-c", "bootx"])
    _warn_if_host_tool_failed(result.returncode)
    print(f"[*] {mode} host commands finished. Device status is unverified.", flush=True)


if __name__ == "__main__":
    main_guard(boot)
