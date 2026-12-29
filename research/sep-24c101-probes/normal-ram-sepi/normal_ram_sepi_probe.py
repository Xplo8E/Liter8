#!/usr/bin/env python3
"""24C101 n104ap: stage a fresh sepi in RAM for a normal-mode manual load.

The four-byte DeviceTree edit makes stock init_data_protection skip its
automatic Preboot load. This boot only stages a volatile, ticketed ramdisk;
the stock manual seputil call is a separate, same-boot step after inspecting
the Serialis file and the mounted filesystems. No Preboot/Data write occurs.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path


ROOT = Path(__file__).resolve().parents[3]
WORK = ROOT / ".ios2731"
PRIVATE = WORK / "sep-research/xs-fork-sep-lineage-24C101"
sys.path.insert(0, str(PRIVATE))
sys.path.insert(0, str(ROOT / "research/sep-24c101-probes/sshrd-direct-sepi"))
import pre_ibec_fresh_original_dt_probe as normal  # noqa: E402
import direct_sepi as ramdisk  # noqa: E402


RUN = WORK / "sep-research/normal-ram-sepi-24C101"
HOST = RUN / "host-preflight"
PATCHED_DT = HOST / "DeviceTree.skip-auto-sepi.im4p"
STAGING = RUN / "Ramdisk.normal-fresh.pending"
STATE = RUN / "normal-fresh-state"
SMOKE_STAGING = RUN / "Ramdisk.saved-ticket-bakecheck"
SMOKE_STATE = RUN / "saved-ticket-bakecheck-state"
CLEAN_STAGING = RUN / "Ramdisk.normal-clean-kernel.pending"
CLEAN_STATE = RUN / "normal-clean-kernel-state"
SLOT2_STAGING = RUN / "Ramdisk.normal-slot2.pending"
SLOT2_STATE = RUN / "normal-slot2-state"
CLEAN_KERNEL = HOST / "clean-kernel/Kernelcache.im4p"
CLEAN_KERNEL_SHA256 = "02a40b0e738e0cc0aba89b18b7866047805d87e9ae19b6110c700a95e8bd612b"
TRAP_DIFFERENCES = (0x21A1D28, 0x21A1D29, 0x21A1D2A, 0x21A1D2B,
                    0x21A1D2C, 0x21A1D2D, 0x21A1D2E, 0x21A1D2F,
                    0x21A1D60, 0x21A1D61, 0x21A1D64, 0x21A1D65,
                    0x21A1D66, 0x21A1D67)
PROPERTY = b"sepfw-load-at-boot" + bytes(32 - len("sepfw-load-at-boot"))
PREIMAGE = PROPERTY + bytes.fromhex("0400000001000000")
REPLACEMENT = PROPERTY + bytes.fromhex("0400000000000000")


def digest(path: Path) -> str:
    return normal.base.digest(path)


def patched_dt() -> bytes:
    source = normal.im4p("DeviceTree").read_bytes()
    if (hashlib.sha256(source).hexdigest() != normal.DT_IM4P_SHA
            or source[13:17] != b"rdtr" or source.count(PREIMAGE) != 1):
        raise RuntimeError("exact DeviceTree preimage changed")
    return source.replace(PREIMAGE, REPLACEMENT, 1)


def chosen_load_flag(image: Path) -> int:
    result = subprocess.run(["ipsw", "dtree", str(image), "--json"],
                            capture_output=True, text=True, timeout=45, check=True)
    tree = json.loads(result.stdout)["device-tree"]
    chosen = [item["chosen"] for item in tree["children"] if "chosen" in item]
    if len(chosen) != 1:
        raise RuntimeError("DeviceTree has no unique /chosen node")
    return chosen[0]["sepfw-load-at-boot"]


def prepare_host() -> tuple[object, dict, int]:
    context, identity, ecid = normal.preflight()
    ramdisk.source_check()
    record = json.loads(ramdisk.PREPARED_RECORD.read_text())
    if (record.get("sourceManifestSHA256") != ramdisk.SOURCE_MANIFEST_SHA256
            or digest(ramdisk.PREPARED / "RestoreRamdisk/restore-base.dmg")
            != record.get("ramdiskPayloadSHA256")):
        raise RuntimeError("prepared RAM carrier changed")
    if chosen_load_flag(normal.im4p("DeviceTree")) != 1:
        raise RuntimeError("normal source does not request automatic sepi load")
    if STAGING.exists() or STATE.exists():
        raise RuntimeError("normal-mode diagnostic output already exists")
    desired = patched_dt()
    HOST.mkdir(parents=True, exist_ok=True)
    if PATCHED_DT.exists():
        if PATCHED_DT.read_bytes() != desired:
            raise RuntimeError("host DeviceTree candidate changed")
    else:
        PATCHED_DT.write_bytes(desired)
    if chosen_load_flag(PATCHED_DT) != 0:
        raise RuntimeError("patched /chosen/sepfw-load-at-boot is not zero")
    saved = HOST / "DeviceTree.saved-ticket.smoke.img4"
    if not saved.exists():
        ramdisk.command([ROOT / ".build/release/liter8", "img4", "create",
                         PATCHED_DT, WORK / "apticket.im4m", saved])
    verify_img4(saved, PATCHED_DT, WORK / "apticket.im4m", HOST / "saved-roundtrip")
    print("host: exact four-byte DeviceTree edit, saved-ticket IMG4, RAM carrier and control verified")
    return context, identity, ecid


def verify_img4(image: Path, payload: Path, ticket: Path, directory: Path) -> None:
    if not directory.exists():
        directory.mkdir(parents=True, exist_ok=False)
        ramdisk.command(["ipsw", "img4", "extract", "--im4p", "--im4m",
                         "--output", directory, image])
    payloads = list(directory.glob("*.im4p"))
    manifests = list(directory.glob("*.im4m"))
    if (len(payloads) != 1 or len(manifests) != 1
            or payloads[0].read_bytes() != payload.read_bytes()
            or manifests[0].read_bytes() != ticket.read_bytes()):
        raise RuntimeError("DeviceTree IMG4 failed round trip")


def sign_patched_dt(ticket: Path, phase: str, staging: Path, state: Path) -> None:
    pending = staging / f"DeviceTree.{phase}.pending.img4"
    ramdisk.command([ROOT / ".build/release/liter8", "img4", "create",
                     PATCHED_DT, ticket, pending])
    verify_img4(pending, PATCHED_DT, ticket, state / phase / "verify" / "DeviceTree-skip-auto")
    os.replace(pending, staging / "DeviceTree.img4")
    ramdisk.update_manifest("DeviceTree")
    normal.base.check_set(staging)


def verify_extended_set(staging: Path) -> None:
    document = ramdisk.build_base.verify_set(staging)
    expected = set(json.loads((normal.SOURCE / "liter8-boot.json").read_text())["artifacts"])
    if (document.get("mode") != "normal" or document.get("withSep") is not True
            or set(document["artifacts"]) != expected | {"RestoreRamdisk.img4"}):
        raise RuntimeError("extended normal boot set has unexpected members")


def prepare_clean_host(*, slot2: bool = False) -> tuple[object, dict, int]:
    context, identity, ecid = normal.preflight()
    ramdisk.source_check()
    staging = SLOT2_STAGING if slot2 else CLEAN_STAGING
    state = SLOT2_STATE if slot2 else CLEAN_STATE
    if staging.exists() or state.exists():
        raise RuntimeError("clean-kernel diagnostic output already exists")
    if not PATCHED_DT.is_file() or PATCHED_DT.read_bytes() != patched_dt():
        raise RuntimeError("exact skip-auto-load DeviceTree candidate missing")
    if chosen_load_flag(PATCHED_DT) != 0:
        raise RuntimeError("clean-kernel DeviceTree does not skip auto load")
    if digest(CLEAN_KERNEL) != CLEAN_KERNEL_SHA256:
        raise RuntimeError("clean endpoint-poll kernel IM4P changed")
    clean, trap = CLEAN_KERNEL.read_bytes(), normal.im4p("Kernelcache").read_bytes()
    differences = tuple(i for i, (a, b) in enumerate(zip(clean, trap)) if a != b)
    if len(clean) != len(trap) or differences != TRAP_DIFFERENCES:
        raise RuntimeError("clean kernel is not the exact 14-byte A22/A23 reversal")
    if (HOST / "clean-kernel/Kernelcache.im4m").read_bytes() != (WORK / "apticket.im4m").read_bytes():
        raise RuntimeError("clean kernel source ticket changed")
    print("host: exact clean endpoint-poll kernel, four-byte DeviceTree edit and control verified")
    return context, identity, ecid


def sign_clean_kernel(ticket: Path, phase: str, staging: Path, state: Path) -> None:
    pending = staging / f"Kernelcache.{phase}.clean.pending.img4"
    ramdisk.command([ROOT / ".build/release/liter8", "img4", "create",
                     CLEAN_KERNEL, ticket, pending])
    verify_img4(pending, CLEAN_KERNEL, ticket, state / phase / "verify" / "Kernelcache-clean")
    os.replace(pending, staging / "Kernelcache.img4")
    ramdisk.update_manifest("Kernelcache")
    normal.base.check_set(staging)


def bake_check() -> None:
    prepare_host()
    if SMOKE_STAGING.exists() or SMOKE_STATE.exists():
        raise RuntimeError("saved-ticket bake-check output already exists")
    shutil.copytree(normal.SOURCE, SMOKE_STAGING)
    SMOKE_STATE.mkdir(parents=True, exist_ok=False)
    (SMOKE_STATE / "saved").mkdir()
    os.environ["TMPDIR"] = str(SMOKE_STATE)
    ramdisk.STAGING = SMOKE_STAGING
    ramdisk.STATE = SMOKE_STATE
    ticket = WORK / "apticket.im4m"
    sign_patched_dt(ticket, "saved", SMOKE_STAGING, SMOKE_STATE)
    sepi = SMOKE_STATE / "saved/sepi.img4"
    ramdisk.sign("sepi", ticket, "saved", output=sepi)
    ramdisk.bake_ramdisk(ticket, "saved", sepi)
    verify_extended_set(SMOKE_STAGING)
    print("host: 20-member normal set, RAM sepi readback and IMG4 round trips passed")


def boot(*, clean: bool = False, slot2: bool = False) -> None:
    clean = clean or slot2
    context, identity, expected_ecid = prepare_clean_host(slot2=slot2) if clean else prepare_host()
    staging = SLOT2_STAGING if slot2 else CLEAN_STAGING if clean else STAGING
    state = SLOT2_STATE if slot2 else CLEAN_STATE if clean else STATE
    irecovery = shutil.which("irecovery")
    if irecovery is None:
        raise RuntimeError("irecovery unavailable")
    initial = normal.base.fresh_ticket._query(irecovery)
    if (initial.get("MODE") != "DFU" or initial.get("PWND") != "usbliter8"
            or int(initial.get("CPID", "0"), 0) != 0x8030
            or int(initial.get("ECID", "0"), 0) != expected_ecid):
        raise RuntimeError("wrong pwnDFU target")
    serial_stat = ramdisk.SERIAL.stat()
    serial_start = serial_stat.st_size
    shutil.copytree(normal.SOURCE, staging)
    state.mkdir(parents=True, exist_ok=False)
    os.environ["TMPDIR"] = str(state)
    normal.STAGING = ramdisk.STAGING = staging
    normal.STATE = ramdisk.STATE = state
    try:
        normal.base.command([ROOT / ".venv/bin/python3", ROOT / "tools/usbliter8ctl",
                             "boot", staging / "iBSS.raw"])
        time.sleep(3)
        before = normal.base.fresh_ticket.read_device_identity(irecovery, wait_seconds=120)
        if before["ecid"] != expected_ecid or before["sep_nonce"] is None:
            raise RuntimeError("iBSS identity or SEP nonce mismatch")
        ticket = normal.mint(context, identity, before, "pre")
        normal.sign_members(ticket, normal.NAMES, "pre")
        sign_patched_dt(ticket, "pre", staging, state)
        if clean:
            sign_clean_kernel(ticket, "pre", staging, state)
        normal.send(irecovery, "iBEC.img4", "go")
        time.sleep(2)
        after = normal.base.fresh_ticket.read_device_identity(irecovery, wait_seconds=120)
        if after["ecid"] != expected_ecid or after["sep_nonce"] is None:
            raise RuntimeError("post-iBEC identity or SEP nonce mismatch")
        phase = "pre"
        if (after["ap_nonce"], after["sep_nonce"]) != (before["ap_nonce"], before["sep_nonce"]):
            ticket = normal.mint(context, identity, after, "post")
            normal.sign_members(ticket, normal.prior.NAMES, "post")
            sign_patched_dt(ticket, "post", staging, state)
            if clean:
                sign_clean_kernel(ticket, "post", staging, state)
            phase = "post"
        ramdisk.verify_fresh_ticket(ticket, after, context)
        sepi = state / phase / "sepi.img4"
        ramdisk.sign("sepi", ticket, phase, output=sepi)
        if clean:
            normal.base.check_set(staging)
            print("fresh normal chain and Data-bound sepi signed to stable live nonces", flush=True)
        else:
            ramdisk.bake_ramdisk(ticket, phase, sepi)
            verify_extended_set(staging)
            print("fresh normal chain and RAM sepi signed to stable live nonces", flush=True)
        normal.base.command([irecovery, "-c", "bgcolor 0 191 255"])
        for name, action, pause in normal.base.SEQUENCE:
            if (staging / name).is_file():
                normal.send(irecovery, name, action)
                if pause:
                    time.sleep(pause)
        if not clean:
            normal.send(irecovery, "RestoreRamdisk.img4", "ramdisk")
            time.sleep(2)
        normal.send(irecovery, "DeviceTree.img4", "devicetree")
        normal.send(irecovery, "SEP.img4", "rsepfirmware")
        normal.base.command([irecovery, "-f", staging / "Kernelcache.img4"], timeout=180)
        if normal.base.fresh_ticket.read_device_identity(irecovery) != after:
            raise RuntimeError("AP or SEP nonce changed before bootx")
        status = normal.base.command([irecovery, "-c", "bootx"], allow_disconnect=True)
        print(f"normal bootx host status {status}; inspect serial before manual load", flush=True)
        time.sleep(5 if clean else 60)
    finally:
        ramdisk.capture_serial(serial_start, serial_stat)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--preflight", action="store_true")
    action.add_argument("--bake-check", action="store_true")
    action.add_argument("--boot", action="store_true")
    action.add_argument("--boot-clean", action="store_true")
    action.add_argument("--preflight-clean", action="store_true")
    action.add_argument("--boot-slot2", action="store_true")
    action.add_argument("--preflight-slot2", action="store_true")
    args = parser.parse_args()
    try:
        if args.preflight:
            prepare_host()
        elif args.bake_check:
            bake_check()
        elif args.preflight_clean:
            prepare_clean_host()
        elif args.boot_clean:
            boot(clean=True)
        elif args.preflight_slot2:
            prepare_clean_host(slot2=True)
        elif args.boot_slot2:
            boot(slot2=True)
        else:
            boot()
    except Exception as error:
        print(f"normal RAM sepi probe stopped: {type(error).__name__}: {error}", file=sys.stderr)
        raise SystemExit(1) from None
