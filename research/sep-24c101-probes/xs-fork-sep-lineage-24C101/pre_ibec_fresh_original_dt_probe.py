#!/usr/bin/env python3
"""24C101 A22/A23: fresh-sign iBEC before upload, retain the kernel-reaching DT.

--preflight is host-only. --boot requires operator direction for the exact
phone and research boot. The verified .ios2731/Ramdisk is never a write target.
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
import full_chain_normal_sep_probe as prior

SOURCE = base.SOURCE
EXTRACTED = base.LINEAGE / "pre-ibec-original-dt-preflight"
STAGING = base.LINEAGE / "Ramdisk.A22-A23.pre-ibec-fresh.original-dt.pending"
STATE = base.LINEAGE / "pre-ibec-fresh-original-dt-state"
SOURCE_MANIFEST_SHA = "0cc6c90eb3a7d27146baa66fa0570dfe8bd18b1ff555b853d298f759a5a95c1a"
CONTROL_MANIFEST_SHA = "190f64285da1b443f3984cb4b8bae8d177bd2608d6b1728ed9201bfcd03ede2e"
IBEC_IM4P_SHA = "e2d937d0bdfb03c8bd6d50b67865ed0b546be861bfdede038426c7d1079da4d4"
DT_IM4P_SHA = "b0ad385d0110666434a20d38d706a38bdc8e553bed1a93589d2eb3e53a292662"
NAMES = ("iBEC", *prior.NAMES)


def im4p(name: str) -> Path:
    directory = EXTRACTED if name in ("iBEC", "DeviceTree") else prior.EXTRACTED
    return directory / name / f"{name}.im4p"


def old_roundtrip(name: str) -> Path:
    directory = EXTRACTED if name in ("iBEC", "DeviceTree") else prior.EXTRACTED
    return directory / name / f"{name}.resigned-old.img4"


def check_ticket_digests(ticket: Path) -> None:
    images = prior.ticket_images(ticket)
    for name in sorted(prior.PASSTHROUGH):
        member = im4p(name)
        entry = images.get(prior.image_type(member), {})
        encoded = entry.get("DGST")
        expected = hashlib.sha384(member.read_bytes()).digest()
        if not isinstance(encoded, str) or base64.b64decode(encoded, validate=True) != expected:
            raise RuntimeError(f"ticket digest differs from {name} IM4P")


def preflight() -> tuple[object, dict, int]:
    if base.digest(SOURCE / "liter8-boot.json") != SOURCE_MANIFEST_SHA:
        raise RuntimeError("original-DT source manifest changed")
    document = base.check_set(SOURCE)
    expected = {"iBSS.raw", "LLB.raw", "iBoot.raw"} | {f"{name}.img4" for name in NAMES}
    if set(document["artifacts"]) != expected:
        raise RuntimeError("unexpected boot member set")
    for name in document["artifacts"]:
        if (SOURCE / name).is_symlink():
            raise RuntimeError("source contains a symlink")
    for name, expected_hash in (("iBEC", IBEC_IM4P_SHA), ("DeviceTree", DT_IM4P_SHA),
                                ("SEP", base.SEP_IM4P_SHA)):
        if base.digest(im4p(name)) != expected_hash:
            raise RuntimeError(f"{name} IM4P changed")
    for name in NAMES:
        original = SOURCE / f"{name}.img4"
        extracted = im4p(name)
        resigned = old_roundtrip(name)
        if not extracted.is_file() or not resigned.is_file() or original.read_bytes() != resigned.read_bytes():
            raise RuntimeError(f"saved-ticket roundtrip failed: {name}")
    check_ticket_digests(base.WORK / "apticket.im4m")
    control = base.WORK / "Ramdisk"
    if base.digest(control / "liter8-boot.json") != CONTROL_MANIFEST_SHA:
        raise RuntimeError("verified control manifest changed")
    control_records = json.loads((control / "liter8-boot.json").read_text())["artifacts"]
    if len(control_records) != 19:
        raise RuntimeError("verified control member count changed")
    for name, record in control_records.items():
        member = control / name
        if (not member.is_file() or member.is_symlink() or member.stat().st_size != record["bytes"]
                or base.digest(member) != record["sha256"]):
            raise RuntimeError(f"verified control member changed: {name}")
    context, build_identity, ecid = base.context_and_identity()
    for tool in (base.ROOT / ".venv/bin/python3", base.ROOT / "tools/usbliter8ctl",
                 base.ROOT / ".build/release/liter8"):
        if not tool.is_file():
            raise RuntimeError(f"required host tool missing: {tool.name}")
    for tool in ("irecovery", "ipsw"):
        if shutil.which(tool) is None:
            raise RuntimeError(f"required host tool missing: {tool}")
    return context, build_identity, ecid


def sign_members(ticket: Path, names: tuple[str, ...], phase: str) -> None:
    document = json.loads((STAGING / "liter8-boot.json").read_text())
    for name in names:
        pending = STAGING / f"{name}.{phase}.pending.img4"
        if pending.exists():
            raise RuntimeError(f"pending {name} already exists")
        base.command([base.ROOT / ".build/release/liter8", "img4", "create", im4p(name), ticket, pending])
        verify_dir = STATE / phase / "verify" / name
        verify_dir.mkdir(parents=True, exist_ok=False)
        base.command(["ipsw", "img4", "extract", "--im4p", "--im4m", "--output", verify_dir, pending])
        payloads = list(verify_dir.glob("*.im4p"))
        manifests = list(verify_dir.glob("*.im4m"))
        if (len(payloads) != 1 or len(manifests) != 1
                or payloads[0].read_bytes() != im4p(name).read_bytes()
                or manifests[0].read_bytes() != ticket.read_bytes()):
            raise RuntimeError(f"new {name} container failed roundtrip")
        os.replace(pending, STAGING / f"{name}.img4")
        image = STAGING / f"{name}.img4"
        document["artifacts"][image.name] = {"bytes": image.stat().st_size, "sha256": base.digest(image)}
    pending_manifest = STAGING / "liter8-boot.json.pending"
    pending_manifest.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n")
    os.replace(pending_manifest, STAGING / "liter8-boot.json")
    base.check_set(STAGING)
    print(f"{phase}: {len(names)} IMG4 members signed and round-tripped", flush=True)


def mint(context: object, build_identity: dict, live: dict, phase: str) -> Path:
    context.state = STATE / phase
    context.state.mkdir(parents=True, exist_ok=False)
    with base.fresh_ticket.managed_tss_proxy(context, euicc_retry=False, publish=False) as proxy:
        base.fresh_ticket.request_ticket(context, proxy_url=proxy,
                                         build_identity=build_identity, identity=live, mode="normal")
    ticket = context.state / "boot/apticket.im4m"
    base.verify_fresh_ticket(ticket, live, context)
    check_ticket_digests(ticket)
    return ticket


def send(irecovery: str, name: str, action: str) -> None:
    base.command([irecovery, "-f", STAGING / name], timeout=180)
    base.command([irecovery, "-c", action])
    print(f"uploaded {name}", flush=True)


def boot() -> None:
    context, build_identity, expected_ecid = preflight()
    if STAGING.exists() or STATE.exists():
        raise RuntimeError("research output already exists")
    irecovery = shutil.which("irecovery")
    if irecovery is None:
        raise RuntimeError("irecovery unavailable")
    initial = base.fresh_ticket._query(irecovery)
    if (initial.get("MODE") != "DFU" or initial.get("PWND") != "usbliter8"
            or int(initial.get("CPID", "0"), 0) != 0x8030
            or int(initial.get("ECID", "0"), 0) != expected_ecid):
        raise RuntimeError("wrong pwnDFU target")
    shutil.copytree(SOURCE, STAGING)
    STATE.mkdir(parents=True, exist_ok=False)
    os.environ["TMPDIR"] = str(STATE)
    print("stage 1: iBSS", flush=True)
    base.command([base.ROOT / ".venv/bin/python3", base.ROOT / "tools/usbliter8ctl", "boot", STAGING / "iBSS.raw"])
    time.sleep(3)
    before = base.fresh_ticket.read_device_identity(irecovery, wait_seconds=120)
    if before["ecid"] != expected_ecid or before["sep_nonce"] is None:
        raise RuntimeError("iBSS target or SEP nonce mismatch")
    ticket = mint(context, build_identity, before, "pre")
    sign_members(ticket, NAMES, "pre")
    print("stage 2: fresh-signed iBEC", flush=True)
    send(irecovery, "iBEC.img4", "go")
    time.sleep(2)
    after = base.fresh_ticket.read_device_identity(irecovery, wait_seconds=120)
    if after["ecid"] != expected_ecid or after["sep_nonce"] is None:
        raise RuntimeError("post-iBEC target or SEP nonce mismatch")
    if (after["ap_nonce"], after["sep_nonce"]) != (before["ap_nonce"], before["sep_nonce"]):
        ticket = mint(context, build_identity, after, "post")
        sign_members(ticket, prior.NAMES, "post")
    else:
        print("post-iBEC AP and SEP nonces unchanged", flush=True)
    base.check_set(STAGING)
    print("stage 3: passthrough firmware", flush=True)
    base.command([irecovery, "-c", "bgcolor 0 191 255"])
    for name, action, pause in base.SEQUENCE:
        if (STAGING / name).is_file():
            send(irecovery, name, action)
            if pause:
                time.sleep(pause)
    time.sleep(2)
    print("stage 5: original DeviceTree, SEP, kernel", flush=True)
    send(irecovery, "DeviceTree.img4", "devicetree")
    send(irecovery, "SEP.img4", "rsepfirmware")
    base.command([irecovery, "-f", STAGING / "Kernelcache.img4"], timeout=180)
    if base.fresh_ticket.read_device_identity(irecovery) != after:
        raise RuntimeError("AP or SEP nonce changed before bootx")
    print("pre-bootx AP and SEP nonces stable", flush=True)
    status = base.command([irecovery, "-c", "bootx"], allow_disconnect=True)
    print(f"bootx sent; host exit status {status}; device result requires serial", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--preflight", action="store_true")
    action.add_argument("--boot", action="store_true")
    args = parser.parse_args()
    try:
        if args.preflight:
            preflight()
            print("exact-build pre-iBEC fresh-ticket original-DT host preflight passed")
        else:
            boot()
    except Exception as error:
        print(f"probe failed: {type(error).__name__}", file=sys.stderr)
        raise SystemExit(1)
