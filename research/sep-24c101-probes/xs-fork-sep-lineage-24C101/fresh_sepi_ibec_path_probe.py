#!/usr/bin/env python3
"""24C101 n104ap: invalidated host candidate for `sepfw-path` preload.

The isolated iBEC changes only its default SEP firmware path to the existing
`/boot/iboot_firmware` path. Host call graph review found that recovery
`bootx` never calls the on-disk boot function that reads this default. The
`--boot` action is therefore deliberately disabled. This artifact remains
only as an exact-byte host check of the rejected idea.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import sys
import time
from pathlib import Path

import fresh_sepi_generic_probe as generic

base = generic.base
prior = generic.prior
ticket_tools = generic.ticket_tools

STAGING = base.LINEAGE / "Ramdisk.A22-A23.fresh-sepi-ibec-path.pending"
STATE = base.LINEAGE / "fresh-sepi-ibec-path-state"
HOST = base.LINEAGE / "fresh-sepi-ibec-path-host-preflight"
PATCHED_IBEC = HOST / "iBEC.sepfw-boot-path.im4p"
BASE_IBEC_RAW_SHA256 = "03ee9c27806341ec0f9ddbbc203ae4f6ea04f630ecc8d5ff65a737fe4760cbad"
BASE_IBEC_IM4P_SHA256 = prior.IBEC_IM4P_SHA
IBEC_HEADER_SIZE = 40
PATCHES = {
    # ADD X4,X4,#0x2fd -> ADD X4,X4,#0x488: default value pointer.
    0x5614: (bytes.fromhex("84f40b91"), bytes.fromhex("84201291")),
    # ADD X6,X4,#0x2b -> ADD X6,X4,#0x15: endpoint after 20-byte path + NUL.
    0x561c: (bytes.fromhex("86ac0091"), bytes.fromhex("86540091")),
}

# Imported signing helpers use module-level paths. Keep this experiment apart
# from the prior device run and the unmodified generic-firmware discriminator.
generic.STAGING = STAGING
generic.STATE = STATE
prior.STAGING = STAGING
prior.STATE = STATE


def patched_ibec_bytes() -> bytes:
    original = prior.im4p("iBEC").read_bytes()
    source_raw = original[IBEC_HEADER_SIZE:]
    if (hashlib.sha256(original).hexdigest() != BASE_IBEC_IM4P_SHA256
            or hashlib.sha256(source_raw).hexdigest() != BASE_IBEC_RAW_SHA256
            or original[13:17] != b"ibec"):
        raise RuntimeError("exact iBEC input changed")
    iboot = (prior.SOURCE / "iBoot.raw").read_bytes()
    if (hashlib.sha256(iboot).hexdigest() != generic.IBOOT_SHA256
            or iboot.find(b"sepfw-path") != 0x136a4b
            or iboot.find(b"/boot/iboot_firmware") != 0x137488):
        raise RuntimeError("exact iBoot path evidence changed")
    if source_raw[0x5608:0x5614] != iboot[0x5608:0x5614]:
        raise RuntimeError("iBEC property registration differs from iBoot")
    patched = bytearray(original)
    for offset, (expected, replacement) in PATCHES.items():
        position = IBEC_HEADER_SIZE + offset
        if patched[position:position + 4] != expected:
            raise RuntimeError(f"iBEC path instruction differs at {offset:#x}")
        patched[position:position + 4] = replacement
    if (patched[IBEC_HEADER_SIZE + 0x5610:IBEC_HEADER_SIZE + 0x5614]
            != bytes.fromhex("840900d0")):
        raise RuntimeError("iBEC default path page differs")
    return bytes(patched)


def preflight() -> tuple[object, dict, int]:
    context, build_identity, ecid = generic.preflight()
    desired = patched_ibec_bytes()
    if not HOST.exists():
        HOST.mkdir(parents=True, exist_ok=False)
        PATCHED_IBEC.write_bytes(desired)
    elif not PATCHED_IBEC.is_file() or PATCHED_IBEC.read_bytes() != desired:
        raise RuntimeError("patched iBEC host artifact changed")
    if STAGING.exists() or STATE.exists():
        raise RuntimeError("experiment output already exists")
    return context, build_identity, ecid


def replace_signed_ibec(ticket: Path) -> None:
    image = STAGING / "iBEC.img4"
    pending = STAGING / "iBEC.path.pending.img4"
    if pending.exists():
        raise RuntimeError("pending path-patched iBEC exists")
    base.command([base.ROOT / ".build/release/liter8", "img4", "create",
                  PATCHED_IBEC, ticket, pending])
    destination = STATE / "pre/verify/iBEC-path"
    destination.mkdir(parents=True, exist_ok=False)
    base.command(["ipsw", "img4", "extract", "--im4p", "--im4m", "--output",
                  destination, pending])
    payloads = list(destination.glob("*.im4p"))
    manifests = list(destination.glob("*.im4m"))
    if (len(payloads) != 1 or len(manifests) != 1
            or payloads[0].read_bytes() != PATCHED_IBEC.read_bytes()
            or manifests[0].read_bytes() != ticket.read_bytes()):
        raise RuntimeError("path-patched iBEC IMG4 failed roundtrip")
    os.replace(pending, image)
    manifest = STAGING / "liter8-boot.json"
    document = json.loads(manifest.read_text())
    document["artifacts"][image.name] = {
        "bytes": image.stat().st_size, "sha256": base.digest(image),
    }
    pending_manifest = STAGING / "liter8-boot.json.pending"
    pending_manifest.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n")
    os.replace(pending_manifest, manifest)
    base.check_set(STAGING)
    print("pre: two-instruction iBEC path IMG4 signed and round-tripped", flush=True)


def boot() -> None:
    raise RuntimeError("invalidated: recovery bootx does not read sepfw-path")
    context, build_identity, expected_ecid = preflight()
    irecovery = shutil.which("irecovery")
    if irecovery is None:
        raise RuntimeError("irecovery unavailable")
    initial = base.fresh_ticket._query(irecovery)
    if (initial.get("MODE") != "DFU" or initial.get("PWND") != "usbliter8"
            or int(initial.get("CPID", "0"), 0) != 0x8030
            or int(initial.get("ECID", "0"), 0) != expected_ecid):
        raise RuntimeError("wrong pwnDFU target")
    shutil.copytree(prior.SOURCE, STAGING)
    STATE.mkdir(parents=True, exist_ok=False)
    os.environ["TMPDIR"] = str(STATE)
    base.command([base.ROOT / ".venv/bin/python3", base.ROOT / "tools/usbliter8ctl",
                  "boot", STAGING / "iBSS.raw"])
    time.sleep(3)
    before = base.fresh_ticket.read_device_identity(irecovery, wait_seconds=120)
    if before["ecid"] != expected_ecid or before["sep_nonce"] is None:
        raise RuntimeError("iBSS target or SEP nonce mismatch")
    ticket = prior.mint(context, build_identity, before, "pre")
    prior.sign_members(ticket, prior.NAMES, "pre")
    replace_signed_ibec(ticket)
    generic.sign_sepi(ticket, "pre")
    prior.send(irecovery, "iBEC.img4", "go")
    time.sleep(2)
    after = base.fresh_ticket.read_device_identity(irecovery, wait_seconds=120)
    if after["ecid"] != expected_ecid or after["sep_nonce"] is None:
        raise RuntimeError("post-iBEC target or SEP nonce mismatch")
    if (after["ap_nonce"], after["sep_nonce"]) != (before["ap_nonce"], before["sep_nonce"]):
        ticket = prior.mint(context, build_identity, after, "post")
        prior.sign_members(ticket, ticket_tools.NAMES, "post")
        generic.sign_sepi(ticket, "post")
    base.check_set(STAGING)
    base.command([irecovery, "-c", "bgcolor 0 191 255"])
    for name, action, pause in base.SEQUENCE:
        if (STAGING / name).is_file():
            prior.send(irecovery, name, action)
            if pause:
                time.sleep(pause)
    base.command([irecovery, "-f", STAGING / "SEPPreload.img4"], timeout=180)
    base.command([irecovery, "-c", "firmware"])
    prior.send(irecovery, "DeviceTree.img4", "devicetree")
    prior.send(irecovery, "SEP.img4", "rsepfirmware")
    base.command([irecovery, "-f", STAGING / "Kernelcache.img4"], timeout=180)
    if base.fresh_ticket.read_device_identity(irecovery) != after:
        raise RuntimeError("AP or SEP nonce changed before bootx")
    status = base.command([irecovery, "-c", "bootx"], allow_disconnect=True)
    print(f"bootx sent; host exit {status}; serial determines device result", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--preflight", action="store_true")
    action.add_argument("--boot", action="store_true")
    args = parser.parse_args()
    try:
        if args.preflight:
            preflight()
            print("exact-build iBEC sepfw-path host preflight passed")
        else:
            boot()
    except Exception as error:
        print(f"probe failed: {type(error).__name__}", file=sys.stderr)
        raise SystemExit(1)
