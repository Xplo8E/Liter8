#!/usr/bin/env python3
"""24C101 n104ap: terminal recovery iBEC preload-property discriminator.

One exact iBEC BL redirects recovery bootx's `/boot/sep-firmware` handler
to the compatible-path `sepi` loader, which also populates iBoot's preload
state. Two BRKs then distinguish the `sub_c9e10` result inside the
DeviceTree property builder: BRK #0xA31 at 0x2ae64 means both preload
globals were nonzero; BRK #0xA30 at 0x2aeb8 means at least one was zero.
No marker means that path was bypassed or iBEC stopped earlier. The same
live-nonce `sepi` IMG4 is uploaded through `rsepfirmware`. This is a
terminal research probe, not a SEP fix. It writes neither the control set
nor device Preboot.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

import fresh_sepi_generic_probe as generic

base = generic.base
prior = generic.prior
ticket_tools = generic.ticket_tools

STAGING = base.LINEAGE / "Ramdisk.A22-A23.fresh-sepi-property-branch.pending"
STATE = base.LINEAGE / "fresh-sepi-property-branch-state"
HOST = base.LINEAGE / "fresh-sepi-property-branch-host-preflight"
PATCHED_IBEC = HOST / "iBEC.preload-property-branch.im4p"
BASE_IBEC_RAW_SHA256 = "03ee9c27806341ec0f9ddbbc203ae4f6ea04f630ecc8d5ff65a737fe4760cbad"
IBEC_HEADER_SIZE = 40
CALLSITE = 0x61BC
OLD_BL = bytes.fromhex("18140394")  # BL sub_cb21c
NEW_BL = bytes.fromhex("ad120394")  # BL sub_cac70
TRAPS = (
    (0x2AE64, bytes.fromhex("600800f0"), bytes.fromhex("204621d4")),
    # Success branch after BL sub_c9e10: BRK #0xA31 in place of ADRP X0.
    (0x2AEB8, bytes.fromhex("a8835ef8"), bytes.fromhex("004621d4")),
    # Zero-result branch: BRK #0xA30 in place of LDUR X8.
)

generic.STAGING = STAGING
generic.STATE = STATE
prior.STAGING = STAGING
prior.STATE = STATE


def patched_ibec_bytes() -> bytes:
    original = prior.im4p("iBEC").read_bytes()
    source_raw = original[IBEC_HEADER_SIZE:]
    iboot = (prior.SOURCE / "iBoot.raw").read_bytes()
    if (base.digest(prior.im4p("iBEC")) != prior.IBEC_IM4P_SHA
            or hashlib.sha256(source_raw).hexdigest() != BASE_IBEC_RAW_SHA256
            or original[13:17] != b"ibec"
            or hashlib.sha256(iboot).hexdigest() != generic.IBOOT_SHA256
            or iboot.find(b"/boot/sep-firmware") != 0x1374B6):
        raise RuntimeError("exact iBEC/rsep carrier input changed")
    position = IBEC_HEADER_SIZE + CALLSITE
    if source_raw[CALLSITE:CALLSITE + 4] != OLD_BL or iboot[CALLSITE:CALLSITE + 4] != OLD_BL:
        raise RuntimeError("recovery bootx callsite differs")
    # The caller at 0x61a4..61bc passes the existing four-register path
    # quartet to both callees. The two terminal markers straddle the
    # 0x2ae5c BL sub_c9e10 / 0x2ae60 CBZ W0 branch. The positive arm
    # reaches 0x2ae64; the zero arm reaches 0x2aeb8. The positive arm's
    # BRK prevents a later fallthrough to the negative marker.
    patched = bytearray(original)
    patched[position:position + 4] = NEW_BL
    for offset, expected, replacement in TRAPS:
        if (source_raw[offset:offset + 4] != expected
                or iboot[offset:offset + 4] != expected):
            raise RuntimeError(f"DeviceTree property branch at {offset:#x} changed")
        patched[IBEC_HEADER_SIZE + offset:IBEC_HEADER_SIZE + offset + 4] = replacement
    changed = {index for index, (old, new) in enumerate(zip(original, patched)) if old != new}
    allowed = {IBEC_HEADER_SIZE + offset + index
               for offset in (CALLSITE, *(item[0] for item in TRAPS))
               for index in range(4)}
    if not changed or not changed <= allowed:
        raise RuntimeError("unexpected iBEC payload change")
    return bytes(patched)


def check_roundtrip(image: Path, im4p: Path, ticket: Path, destination: Path) -> None:
    destination.mkdir(parents=True, exist_ok=False)
    base.command(["ipsw", "img4", "extract", "--im4p", "--im4m", "--output", destination, image])
    payloads = list(destination.glob("*.im4p"))
    manifests = list(destination.glob("*.im4m"))
    if (len(payloads) != 1 or len(manifests) != 1
            or payloads[0].read_bytes() != im4p.read_bytes()
            or manifests[0].read_bytes() != ticket.read_bytes()):
        raise RuntimeError("iBEC IMG4 failed roundtrip")


def preflight() -> tuple[object, dict, int]:
    context, build_identity, ecid = generic.preflight()
    desired = patched_ibec_bytes()
    if not HOST.exists():
        HOST.mkdir(parents=True, exist_ok=False)
        PATCHED_IBEC.write_bytes(desired)
        saved = HOST / "iBEC.saved-ticket.smoke.img4"
        ticket = base.WORK / "apticket.im4m"
        base.command([base.ROOT / ".build/release/liter8", "img4", "create",
                      PATCHED_IBEC, ticket, saved])
        check_roundtrip(saved, PATCHED_IBEC, ticket, HOST / "roundtrip")
    elif not PATCHED_IBEC.is_file() or PATCHED_IBEC.read_bytes() != desired:
        raise RuntimeError("patched iBEC host artifact changed")
    else:
        saved = HOST / "iBEC.saved-ticket.smoke.img4"
        extracted = list((HOST / "roundtrip").glob("*.im4p"))
        manifests = list((HOST / "roundtrip").glob("*.im4m"))
        if (not saved.is_file() or len(extracted) != 1 or len(manifests) != 1
                or extracted[0].read_bytes() != desired
                or manifests[0].read_bytes() != (base.WORK / "apticket.im4m").read_bytes()):
            raise RuntimeError("iBEC host roundtrip artifact changed")
    if STAGING.exists() or STATE.exists():
        raise RuntimeError("experiment output already exists")
    return context, build_identity, ecid


def replace_signed_ibec(ticket: Path) -> None:
    image = STAGING / "iBEC.img4"
    pending = STAGING / "iBEC.preload.pending.img4"
    if pending.exists():
        raise RuntimeError("pending iBEC output exists")
    base.command([base.ROOT / ".build/release/liter8", "img4", "create",
                  PATCHED_IBEC, ticket, pending])
    check_roundtrip(pending, PATCHED_IBEC, ticket, STATE / "pre/verify/iBEC-preload")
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
    print("pre: guarded iBEC preload-property branch trap signed and round-tripped", flush=True)


def send_sepi_and_check_command(irecovery: str) -> None:
    image = STAGING / "SEPPreload.img4"
    base.command([irecovery, "-f", image], timeout=180)
    result = subprocess.run([irecovery, "-c", "rsepfirmware"],
                            capture_output=True, timeout=45)
    (STATE / "rsepfirmware.stdout.raw").write_bytes(result.stdout)
    (STATE / "rsepfirmware.stderr.raw").write_bytes(result.stderr)
    rejection = re.search(rb"(?i)\b(error|failed|invalid|reject(?:ed)?|"
                          rb"unsupported|unknown command|unable|cannot)\b",
                          result.stdout + b"\n" + result.stderr)
    if result.returncode or rejection:
        raise RuntimeError("rsepfirmware command failed or reported rejection")
    print("fresh sepi rsepfirmware host command exited 0 without explicit rejection", flush=True)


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
    prior.send(irecovery, "DeviceTree.img4", "devicetree")
    send_sepi_and_check_command(irecovery)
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
            print("exact-build recovery preload-property branch host preflight passed")
        else:
            boot()
    except Exception as error:
        print(f"probe failed: {type(error).__name__}", file=sys.stderr)
        raise SystemExit(1)
