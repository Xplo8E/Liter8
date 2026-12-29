#!/usr/bin/env python3
"""24C101 n104ap: test fresh `sepi` via iBoot's generic firmware path.

--preflight is host-only. --boot requires direction for this exact phone and
one expected diagnostic panic. The verified .ios2731/Ramdisk and Preboot are
never written. This is a route discriminator, not a native-SEP fix.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import shutil
import sys
import time
from pathlib import Path

import fresh_sep_ticket_probe as base
import pre_ibec_fresh_original_dt_probe as prior
import full_chain_normal_sep_probe as ticket_tools

SEPI = base.WORK / "iPhone12,1_27.3.1_24C101_Restore/Firmware/all_flash/sep-firmware.n104.RELEASE.im4p"
SEPI_SHA256 = "6a2f7562aa943f9b9368a423bd0a9cb61bf9f0dde923312b19fde3d9ad292c3f"
IBOOT_SHA256 = "721514f40032af8dd9938b47dd395516d3e234ff8715b1ffb06c79ded4e00caa"
STAGING = base.LINEAGE / "Ramdisk.A22-A23.fresh-sepi-generic.pending"
STATE = base.LINEAGE / "fresh-sepi-generic-state"
HOST = base.LINEAGE / "fresh-sepi-generic-host-preflight"

# The imported signing functions are from the already host/device-exercised
# pre-iBEC probe. Give them this experiment's private output locations.
prior.STAGING = STAGING
prior.STATE = STATE


def check_sepi_digest(ticket: Path) -> None:
    entry = ticket_tools.ticket_images(ticket).get("sepi", {})
    encoded = entry.get("DGST")
    if (not isinstance(encoded, str)
            or base64.b64decode(encoded, validate=True) != hashlib.sha384(SEPI.read_bytes()).digest()):
        raise RuntimeError("ticket does not name the exact 24C101 sepi IM4P")


def check_container(image: Path, ticket: Path, destination: Path) -> None:
    destination.mkdir(parents=True, exist_ok=False)
    base.command(["ipsw", "img4", "extract", "--im4p", "--im4m", "--output", destination, image])
    payloads = list(destination.glob("*.im4p"))
    manifests = list(destination.glob("*.im4m"))
    if (len(payloads) != 1 or len(manifests) != 1
            or payloads[0].read_bytes() != SEPI.read_bytes()
            or manifests[0].read_bytes() != ticket.read_bytes()):
        raise RuntimeError("sepi IMG4 did not round-trip")


def sign_sepi(ticket: Path, phase: str) -> None:
    check_sepi_digest(ticket)
    image = STAGING / "SEPPreload.img4"
    pending = STAGING / f"SEPPreload.{phase}.pending.img4"
    if pending.exists():
        raise RuntimeError("pending sepi output already exists")
    base.command([base.ROOT / ".build/release/liter8", "img4", "create", SEPI, ticket, pending])
    check_container(pending, ticket, STATE / phase / "sepi-roundtrip")
    os.replace(pending, image)
    print(f"{phase}: fresh sepi signed and round-tripped", flush=True)


def preflight() -> tuple[object, dict, int]:
    context, build_identity, ecid = prior.preflight()
    if (base.digest(SEPI) != SEPI_SHA256 or SEPI.read_bytes()[13:17] != b"sepi"
            or base.digest(prior.SOURCE / "iBoot.raw") != IBOOT_SHA256):
        raise RuntimeError("exact 24C101 sepi or iBoot input changed")
    saved_ticket = base.WORK / "apticket.im4m"
    check_sepi_digest(saved_ticket)
    if not HOST.exists():
        HOST.mkdir(parents=True, exist_ok=False)
        image = HOST / "SEPPreload.saved.img4"
        base.command([base.ROOT / ".build/release/liter8", "img4", "create", SEPI, saved_ticket, image])
        check_container(image, saved_ticket, HOST / "roundtrip")
    else:
        image = HOST / "SEPPreload.saved.img4"
        payloads = list((HOST / "roundtrip").glob("*.im4p"))
        manifests = list((HOST / "roundtrip").glob("*.im4m"))
        if (not image.is_file() or len(payloads) != 1 or len(manifests) != 1
                or payloads[0].read_bytes() != SEPI.read_bytes()
                or manifests[0].read_bytes() != saved_ticket.read_bytes()):
            raise RuntimeError("old-ticket sepi preflight artifact changed")
    if STAGING.exists() or STATE.exists():
        raise RuntimeError("experiment output already exists")
    return context, build_identity, ecid


def boot() -> None:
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
    base.command([base.ROOT / ".venv/bin/python3", base.ROOT / "tools/usbliter8ctl", "boot", STAGING / "iBSS.raw"])
    time.sleep(3)
    before = base.fresh_ticket.read_device_identity(irecovery, wait_seconds=120)
    if before["ecid"] != expected_ecid or before["sep_nonce"] is None:
        raise RuntimeError("iBSS target or SEP nonce mismatch")
    ticket = prior.mint(context, build_identity, before, "pre")
    prior.sign_members(ticket, prior.NAMES, "pre")
    sign_sepi(ticket, "pre")
    prior.send(irecovery, "iBEC.img4", "go")
    time.sleep(2)
    after = base.fresh_ticket.read_device_identity(irecovery, wait_seconds=120)
    if after["ecid"] != expected_ecid or after["sep_nonce"] is None:
        raise RuntimeError("post-iBEC target or SEP nonce mismatch")
    if (after["ap_nonce"], after["sep_nonce"]) != (before["ap_nonce"], before["sep_nonce"]):
        ticket = prior.mint(context, build_identity, after, "post")
        prior.sign_members(ticket, ticket_tools.NAMES, "post")
        sign_sepi(ticket, "post")
    base.check_set(STAGING)
    base.command([irecovery, "-c", "bgcolor 0 191 255"])
    for name, action, pause in base.SEQUENCE:
        if (STAGING / name).is_file():
            prior.send(irecovery, name, action)
            if pause:
                time.sleep(pause)
    # Test whether generic firmware staging supplies iBoot's `sepi` preload.
    # Keep the separate, ordinary `rsepfirmware` upload unchanged.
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
            print("exact-build fresh sepi generic-firmware host preflight passed")
        else:
            boot()
    except Exception as error:
        print(f"probe failed: {type(error).__name__}", file=sys.stderr)
        raise SystemExit(1)
