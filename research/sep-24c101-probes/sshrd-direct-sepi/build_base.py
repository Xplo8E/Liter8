#!/usr/bin/env python3
"""Build an isolated, saved-ticket 24C101 SSHRD base for a later SEP test.

Host only. --build uses the existing SSHRD image builder, including host sudo.
It never publishes over .ios2731/Ramdisk or sends anything to the phone.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[3]
WORK = ROOT / ".ios2731"
RUN = WORK / "sep-research/sshrd-direct-sepi-24C101"
CONTROL = WORK / "Ramdisk"
CONTROL_MANIFEST_SHA256 = "190f64285da1b443f3984cb4b8bae8d177bd2608d6b1728ed9201bfcd03ede2e"
TICKET_SHA256 = "e05bb67b6a89c4bc9f19ed13d3e68e2869135cb579b8e5d41ad790a3ea862f6d"
SOURCE_SHA256 = {
    "iBSS": "6fad58373c47cb7f05bd77aa6fbdfb89d796b848de75651ed12e04f9a060c8fd",
    "iBEC": "72cfa6f8dfd9c5e6bf2ec0da64926d0bc13c29d29502c39ff7618b85a70e255c",
    "RestoreDeviceTree": "1283400907ae3d103fab5fee72c1e74f79342b4cf6a669411e1e65c71b673e23",
    "RestoreKernelCache": "920e250b3403c3fcbaebd2252eac3146a04465852df7cf36239c67be19428ac1",
    "RestoreRamDisk": "fa453d3502e11697d5f8ea579fbab6b3a2ecf138ad6a36283677514d35430576",
}


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(8 * 1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def verify_set(directory: Path, *, manifest_hash: str | None = None) -> dict:
    manifest = directory / "liter8-boot.json"
    if manifest_hash is not None and sha256(manifest) != manifest_hash:
        raise RuntimeError(f"boot manifest changed: {directory}")
    document = json.loads(manifest.read_text())
    if document.get("profileID") != "iphone12,1-n104ap-24C101":
        raise RuntimeError("boot set has the wrong profile")
    for name, item in document["artifacts"].items():
        path = directory / name
        if (not path.is_file() or path.is_symlink() or path.stat().st_size != item["bytes"]
                or sha256(path) != item["sha256"]):
            raise RuntimeError(f"boot member changed: {name}")
    return document


def preflight() -> None:
    if RUN.exists() or RUN.is_symlink():
        raise RuntimeError(f"isolated output already exists: {RUN}")
    control = verify_set(CONTROL, manifest_hash=CONTROL_MANIFEST_SHA256)
    if control.get("mode") != "normal" or control.get("kernelPlan") != "boot-jit":
        raise RuntimeError("active control is not the verified boot-jit set")
    document = json.loads((WORK / "context.json").read_text())
    if (document.get("schema"), document.get("profileID"), document.get("build"),
            document.get("deviceClass")) != (2, "iphone12,1-n104ap-24C101", "24C101", "n104ap"):
        raise RuntimeError("wrong 24C101 n104ap context")
    source = Path(document["sourceRoot"]).resolve()
    for name, expected in SOURCE_SHA256.items():
        path = (source / document["components"][name]).resolve()
        if not path.is_relative_to(source) or sha256(path) != expected:
            raise RuntimeError(f"exact input changed: {name}")
    if sha256(WORK / "apticket.im4m") != TICKET_SHA256:
        raise RuntimeError("saved ticket changed")
    if not (ROOT / ".build/release/liter8").is_file():
        raise RuntimeError("Liter8 release binary missing")
    if shutil.disk_usage(WORK).free < 2 * 1024**3:
        raise RuntimeError("less than 2 GiB free on work volume")
    print("exact 24C101 inputs, saved ticket, and 19-member control verified")
    print(f"isolated output: {RUN}")
    print("--build will invoke host sudo inside the existing SSHRD builder")


def build() -> None:
    preflight()
    RUN.mkdir(parents=True, exist_ok=False)
    os.environ.update({
        "TMPDIR": str(RUN),
        "LITER8_CONTEXT": str(WORK / "context.json"),
        "LITER8_SELF": str(ROOT / ".build/release/liter8"),
        "LITER8_RESOURCE_DIR": str(ROOT),
        "LITER8_AP_TICKET": str(WORK / "apticket.im4m"),
    })
    sys.path.insert(0, str(ROOT / "scripts"))
    import boot_artifacts
    import liter8_workflow
    import sshrd

    def privileged_with_private_tmp(arguments: list[object]) -> None:
        command = [str(arg) for arg in arguments]
        if os.geteuid() != 0:
            quiet = f"{sshrd.HDIUTIL_QUIET_VARIABLE}={os.environ.get(sshrd.HDIUTIL_QUIET_VARIABLE, '1')}"
            command = ["/usr/bin/sudo", "/usr/bin/env", quiet, f"TMPDIR={RUN}", *command]
        liter8_workflow.run(command)

    # The production helper passes HDIUTIL_QUIET across sudo. Keep its exact
    # operations while also keeping privileged temporary files off /tmp.
    sshrd.privileged = privileged_with_private_tmp
    os.chdir(RUN)
    boot_artifacts.build_restore_boot()
    output = verify_set(RUN / "Ramdisk")
    if output.get("mode") != "restore" or "RestoreRamdisk.img4" not in output["artifacts"]:
        raise RuntimeError("isolated SSHRD output has the wrong mode or members")
    print(f"isolated SSHRD base built: {len(output['artifacts'])} verified artifacts")
    print(f"manifest SHA-256: {sha256(RUN / 'Ramdisk/liter8-boot.json')}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--preflight", action="store_true")
    action.add_argument("--build", action="store_true")
    args = parser.parse_args()
    try:
        build() if args.build else preflight()
    except (KeyError, OSError, ValueError, RuntimeError) as error:
        raise SystemExit(str(error)) from error
