#!/usr/bin/env python3
"""24C101 n104ap: test a real SEPFW allocation from recovery's sepi upload.

The exact iBEC rsepfirmware handler has already parsed and validated the
uploaded IMG4 when this guarded branch runs. Its parsed tuple and scratch
bounds are rearranged to call the stock sepfw_writer, which independently
allocates the SEPFW payload after building uStuff. Fresh-ticket variants
upload a nonce-bound sepi; the saved-ticket variant is a controlled
comparison. This is a research candidate, not a validated fix.
It writes neither the control set nor device Preboot.
"""

from __future__ import annotations

import argparse
import base64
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
PRIVATE_LINEAGE = base.WORK / "sep-research/xs-fork-sep-lineage-24C101"

STAGING = PRIVATE_LINEAGE / "Ramdisk.A22-A23.fresh-sepi-sepfw-writer.pending"
STATE = PRIVATE_LINEAGE / "fresh-sepi-sepfw-writer-state"
HOST = PRIVATE_LINEAGE / "fresh-sepi-sepfw-writer-host-preflight"
PATCHED_IBEC = HOST / "iBEC.sepfw-writer.im4p"
CLEAN_KERNEL = base.WORK / "sep-research/normal-ram-sepi-24C101/host-preflight/clean-kernel/Kernelcache.im4p"
CLEAN_KERNEL_SHA256 = "02a40b0e738e0cc0aba89b18b7866047805d87e9ae19b6110c700a95e8bd612b"
SENDFAIL_KERNEL = HOST / "Kernelcache.clean-sendfail-continue.im4p"
SENDFAIL_IM4P_OFFSET = 56 + 0x219A2A8
SENDFAIL_OLD = bytes.fromhex("17010034")  # CBZ W23, success cleanup
SENDFAIL_NEW = bytes.fromhex("08000014")  # B success cleanup, research only
TRAP_DIFFERENCES = (0x21A1D28, 0x21A1D29, 0x21A1D2A, 0x21A1D2B,
                    0x21A1D2C, 0x21A1D2D, 0x21A1D2E, 0x21A1D2F,
                    0x21A1D60, 0x21A1D61, 0x21A1D64, 0x21A1D65,
                    0x21A1D66, 0x21A1D67)
CLEAN = False
SENDFAIL_CONTINUE = False
SAVED = False
BASE_IBEC_RAW_SHA256 = "03ee9c27806341ec0f9ddbbc203ae4f6ea04f630ecc8d5ff65a737fe4760cbad"
IBEC_HEADER_SIZE = 40
CALLSITE = 0xCB56C                 # BL sub_ca624, recovery rsepfirmware success arm
CAVE = 0xD1328                    # zero-filled RX gap after a non-fallthrough B
SEPFW_WRITER = 0xCA2CC            # real writer, allocates SEPFW separately
OLD_BL = bytes.fromhex("2efcff97")
CAVE_PREFIX = bytes.fromhex(
    "e80b40f9 e91340f9 ea1740f9"  # X8/X9/X10 <- old stack args
    "e80700f9 e90f00f9 ea1300f9"  # writer's five stack args
    "e00316aa e10318aa e20319aa e3031aaa"  # parsed IMG4 tuple
    "240d8e52 a46cae72"          # W4 = 'sepi'
    "e50317aa e60313aa e70314aa"  # source end and upload tuple
)
CAVE_SIZE = len(CAVE_PREFIX) + 4


def arm64_branch(source: int, target: int, *, link: bool) -> bytes:
    delta = target - source
    if delta % 4 or not -(1 << 27) <= delta < (1 << 27):
        raise RuntimeError("iBEC branch target outside ARM64 range")
    opcode = 0x94000000 if link else 0x14000000
    return (opcode | ((delta >> 2) & 0x03FFFFFF)).to_bytes(4, "little")

# The tracked scripts are source snapshots; their extraction and ticket
# artifacts live in the original ignored research directory.
base.LINEAGE = PRIVATE_LINEAGE
base.SEP_IM4P = PRIVATE_LINEAGE / "SEP.im4p"
prior.EXTRACTED = PRIVATE_LINEAGE / "pre-ibec-original-dt-preflight"
ticket_tools.EXTRACTED = PRIVATE_LINEAGE / "full-chain-host-preflight"
generic.HOST = PRIVATE_LINEAGE / "fresh-sepi-generic-host-preflight"
generic.STAGING = STAGING
generic.STATE = STATE
prior.STAGING = STAGING
prior.STATE = STATE


def configure_clean() -> None:
    global STAGING, STATE, CLEAN
    CLEAN = True
    STAGING = PRIVATE_LINEAGE / "Ramdisk.fresh-sepi-sepfw-writer.clean.pending"
    STATE = PRIVATE_LINEAGE / "fresh-sepi-sepfw-writer-clean-state"
    generic.STAGING = prior.STAGING = STAGING
    generic.STATE = prior.STATE = STATE


def configure_sendfail() -> None:
    global STAGING, STATE, CLEAN_KERNEL, CLEAN_KERNEL_SHA256, SENDFAIL_CONTINUE
    configure_clean()
    SENDFAIL_CONTINUE = True
    STAGING = PRIVATE_LINEAGE / "Ramdisk.fresh-sepi-sepfw-writer.sendfail.pending"
    STATE = PRIVATE_LINEAGE / "fresh-sepi-sepfw-writer-sendfail-state"
    generic.STAGING = prior.STAGING = STAGING
    generic.STATE = prior.STATE = STATE
    source = CLEAN_KERNEL.read_bytes()
    if (hashlib.sha256(source).hexdigest() != CLEAN_KERNEL_SHA256
            or source[SENDFAIL_IM4P_OFFSET:SENDFAIL_IM4P_OFFSET + 4] != SENDFAIL_OLD
            or source[56:60] != bytes.fromhex("cffaedfe")):
        raise RuntimeError("clean Booter send-failure branch changed")
    candidate = bytearray(source)
    candidate[SENDFAIL_IM4P_OFFSET:SENDFAIL_IM4P_OFFSET + 4] = SENDFAIL_NEW
    if SENDFAIL_KERNEL.exists():
        if SENDFAIL_KERNEL.read_bytes() != candidate:
            raise RuntimeError("send-failure diagnostic kernel changed")
    else:
        SENDFAIL_KERNEL.write_bytes(candidate)
    CLEAN_KERNEL = SENDFAIL_KERNEL
    CLEAN_KERNEL_SHA256 = hashlib.sha256(candidate).hexdigest()


def configure_saved() -> None:
    global STAGING, STATE, SAVED
    configure_sendfail()
    SAVED = True
    STAGING = PRIVATE_LINEAGE / "Ramdisk.saved-sepi-sepfw-writer.pending"
    STATE = PRIVATE_LINEAGE / "saved-sepi-sepfw-writer-state"
    generic.STAGING = prior.STAGING = STAGING
    generic.STATE = prior.STATE = STATE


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
        raise RuntimeError("rsepfirmware writer callsite differs")
    if (CAVE_SIZE != 64 or CAVE % 4 or
            any(source_raw[CAVE:CAVE + CAVE_SIZE]) or
            any(iboot[CAVE:CAVE + CAVE_SIZE]) or
            source_raw[CAVE - 4:CAVE] != bytes.fromhex("88ce0014")):
        raise RuntimeError("iBEC RX code cave differs")
    # At cb56c: X22/X24/X25/X26 are the parsed IMG4 tuple; X23 is the
    # source end; X19/X20/X21 are the upload tuple. The handler's scratch
    # pointer and bounds are on SP+0x10, +0x20, +0x28. The cave reshapes
    # those into the five stack arguments used by the stock on-disk caller.
    # Tail B preserves LR from the patched BL, so the writer returns to
    # the handler's existing zero/success check at cb570.
    patched = bytearray(original)
    patched[position:position + 4] = arm64_branch(CALLSITE, CAVE, link=True)
    cave = CAVE_PREFIX + arm64_branch(CAVE + len(CAVE_PREFIX), SEPFW_WRITER, link=False)
    patched[IBEC_HEADER_SIZE + CAVE:IBEC_HEADER_SIZE + CAVE + CAVE_SIZE] = cave
    changed = [i for i, (before, after) in enumerate(zip(original, patched)) if before != after]
    expected = set(range(position, position + 4)) | set(range(
        IBEC_HEADER_SIZE + CAVE, IBEC_HEADER_SIZE + CAVE + CAVE_SIZE))
    if set(changed) != expected - {i for i in expected if patched[i] == original[i]}:
        raise RuntimeError("iBEC patch changed bytes outside guarded sites")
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
    if CLEAN:
        if base.digest(CLEAN_KERNEL) != CLEAN_KERNEL_SHA256:
            raise RuntimeError("nonterminal endpoint-poll kernel changed")
        clean, trap = CLEAN_KERNEL.read_bytes(), prior.im4p("Kernelcache").read_bytes()
        differences = tuple(i for i, (a, b) in enumerate(zip(clean, trap)) if a != b)
        extra = (SENDFAIL_IM4P_OFFSET, SENDFAIL_IM4P_OFFSET + 1,
                 SENDFAIL_IM4P_OFFSET + 3) if SENDFAIL_CONTINUE else ()
        if len(clean) != len(trap) or differences != tuple(sorted(TRAP_DIFFERENCES + extra)):
            raise RuntimeError("kernel is not the exact A22/A23 trap reversal")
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
    print("pre: recovery SEPFW writer iBEC signed and round-tripped", flush=True)


def replace_signed_clean_kernel(ticket: Path, phase: str) -> None:
    if not CLEAN:
        return
    image = STAGING / "Kernelcache.img4"
    pending = STAGING / f"Kernelcache.{phase}.clean.pending.img4"
    if pending.exists():
        raise RuntimeError("pending clean kernel output exists")
    base.command([base.ROOT / ".build/release/liter8", "img4", "create",
                  CLEAN_KERNEL, ticket, pending])
    check_roundtrip(pending, CLEAN_KERNEL, ticket,
                    STATE / phase / "verify/Kernelcache-clean")
    os.replace(pending, image)
    manifest = STAGING / "liter8-boot.json"
    document = json.loads(manifest.read_text())
    document["artifacts"][image.name] = {"bytes": image.stat().st_size,
                                          "sha256": base.digest(image)}
    pending_manifest = STAGING / "liter8-boot.json.pending"
    pending_manifest.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n")
    os.replace(pending_manifest, manifest)
    base.check_set(STAGING)
    print(f"{phase}: nonterminal endpoint-poll kernel signed and round-tripped", flush=True)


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
    label = "saved" if SAVED else "fresh"
    print(f"{label} sepi rsepfirmware host command exited 0 without explicit rejection", flush=True)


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
    replace_signed_clean_kernel(ticket, "pre")
    generic.sign_sepi(ticket, "pre")
    prior.send(irecovery, "iBEC.img4", "go")
    time.sleep(2)
    after = base.fresh_ticket.read_device_identity(irecovery, wait_seconds=120)
    if after["ecid"] != expected_ecid or after["sep_nonce"] is None:
        raise RuntimeError("post-iBEC target or SEP nonce mismatch")
    if (after["ap_nonce"], after["sep_nonce"]) != (before["ap_nonce"], before["sep_nonce"]):
        ticket = prior.mint(context, build_identity, after, "post")
        prior.sign_members(ticket, ticket_tools.NAMES, "post")
        replace_signed_clean_kernel(ticket, "post")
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


def saved_ticket_nonce_matches(ticket: Path, live: dict) -> dict[str, bool]:
    result = subprocess.run(["ipsw", "img4", "im4m", "info", "--json", ticket],
                            capture_output=True, text=True, check=True, timeout=45)
    properties = json.loads(result.stdout)["properties"]
    ap = base64.b64decode(properties["BNCH"], validate=True)
    sep = base64.b64decode(properties["snon"], validate=True)
    if len(ap) != 32 or len(sep) != 20 or live["sep_nonce"] is None:
        raise RuntimeError("saved ticket nonce shape changed")
    return {"ap_nonce_match": ap == bytes.fromhex(live["ap_nonce"]),
            "sep_nonce_match": sep == bytes.fromhex(live["sep_nonce"])}


def boot_saved() -> None:
    _, _, expected_ecid = preflight()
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
    live = base.fresh_ticket.read_device_identity(irecovery, wait_seconds=120)
    if live["ecid"] != expected_ecid:
        raise RuntimeError("iBSS target changed")
    ticket = base.WORK / "apticket.im4m"
    matches = saved_ticket_nonce_matches(ticket, live)
    (STATE / "saved-ticket-nonce-match.json").write_text(json.dumps(matches, indent=2) + "\n")
    print(f"saved ticket nonce match: AP={matches['ap_nonce_match']} SEP={matches['sep_nonce_match']}",
          flush=True)
    replace_signed_ibec(ticket)
    replace_signed_clean_kernel(ticket, "saved")
    generic.sign_sepi(ticket, "saved")
    prior.send(irecovery, "iBEC.img4", "go")
    time.sleep(2)
    after = base.fresh_ticket.read_device_identity(irecovery, wait_seconds=120)
    if after["ecid"] != expected_ecid:
        raise RuntimeError("post-iBEC target changed")
    (STATE / "nonces-stable-after-ibec.json").write_text(json.dumps({
        "ap_nonce_stable": live["ap_nonce"] == after["ap_nonce"],
        "sep_nonce_stable": live["sep_nonce"] == after["sep_nonce"],
    }, indent=2) + "\n")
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
    status = base.command([irecovery, "-c", "bootx"], allow_disconnect=True)
    print(f"saved bootx sent; host exit {status}; serial determines device result", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--preflight", action="store_true")
    action.add_argument("--boot", action="store_true")
    action.add_argument("--preflight-clean", action="store_true")
    action.add_argument("--boot-clean", action="store_true")
    action.add_argument("--preflight-sendfail", action="store_true")
    action.add_argument("--boot-sendfail", action="store_true")
    action.add_argument("--preflight-saved", action="store_true")
    action.add_argument("--boot-saved", action="store_true")
    args = parser.parse_args()
    try:
        if args.preflight_saved or args.boot_saved:
            configure_saved()
        elif args.preflight_sendfail or args.boot_sendfail:
            configure_sendfail()
        elif args.preflight_clean or args.boot_clean:
            configure_clean()
        if args.preflight or args.preflight_clean or args.preflight_sendfail or args.preflight_saved:
            preflight()
            print("exact-build recovery SEPFW writer host preflight passed")
        elif args.boot_saved:
            boot_saved()
        else:
            boot()
    except Exception as error:
        print(f"probe failed: {type(error).__name__}", file=sys.stderr)
        raise SystemExit(1)
