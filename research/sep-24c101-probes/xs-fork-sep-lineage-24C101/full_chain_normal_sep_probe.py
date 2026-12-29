#!/usr/bin/env python3
"""Exact-24C101 A22/A23 probe with normal-sep DT and live post-iBEC ticket.

Preflight is host-only. Boot requires operator direction and leaves the
verified .ios2731/Ramdisk untouched. This is a research probe, not fw boot.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import fresh_sep_ticket_probe as base

SOURCE = base.WORK / "sep-research/Ramdisk.A22-A23.correct-normal-sep.unbooted"
EXTRACTED = base.LINEAGE / "full-chain-host-preflight"
STAGING = base.LINEAGE / "Ramdisk.A22-A23.full-fresh.normal-sep.pending"
STATE = base.LINEAGE / "full-chain-normal-sep-state"
SOURCE_MANIFEST_SHA = "964f6fba162bdcff2ca0604c1ee6dbd1e7ad688ffe13ff85694be11cd20fecff"
DT_IM4P_SHA = "d009c92fec6a4c24e02391c6e36191bd86f17b088d2fbc895d6b40ddfceaabbf"
SEP_IM4P_SHA = base.SEP_IM4P_SHA
NAMES = (
    "RestoreLogo", "ANE", "AOP", "AVE", "SPTM", "TXM", "GFX", "ISP",
    "PMP", "RestoreTrustCache", "SIO", "WCH", "DeviceTree", "SEP",
    "Kernelcache",
)
PASSTHROUGH = frozenset((
    "ANE", "AOP", "AVE", "GFX", "ISP", "PMP", "RestoreTrustCache",
    "RestoreLogo", "SEP", "SIO", "SPTM", "WCH",
))


def im4p(name: str) -> Path:
    return EXTRACTED / name / f"{name}.im4p"


def ticket_images(ticket: Path) -> dict:
    result = subprocess.run(
        ["ipsw", "img4", "im4m", "info", "--json", str(ticket)],
        capture_output=True, text=True, timeout=45, check=True,
    )
    return json.loads(result.stdout)["images"]


def image_type(path: Path) -> str:
    result = subprocess.run(
        ["ipsw", "img4", "im4p", "info", "--json", str(path)],
        capture_output=True, text=True, timeout=45, check=True,
    )
    return json.loads(result.stdout)["type"]


def check_ticket_digests(ticket: Path) -> None:
    images = ticket_images(ticket)
    for name in sorted(PASSTHROUGH):
        path = im4p(name)
        entry = images.get(image_type(path), {})
        expected = hashlib.sha384(path.read_bytes()).digest()
        encoded = entry.get("DGST")
        if not isinstance(encoded, str) or base64.b64decode(encoded, validate=True) != expected:
            raise RuntimeError(f"ticket digest differs from {name} IM4P")


def preflight() -> tuple[object, dict, int]:
    if base.digest(SOURCE / "liter8-boot.json") != SOURCE_MANIFEST_SHA:
        raise RuntimeError("corrected source manifest changed")
    document = base.check_set(SOURCE)
    if set(document["artifacts"]) != {"iBSS.raw", "LLB.raw", "iBoot.raw", "iBEC.img4"} | {
        f"{name}.img4" for name in NAMES
    }:
        raise RuntimeError("unexpected boot member set")
    for name in document["artifacts"]:
        if (SOURCE / name).is_symlink():
            raise RuntimeError("source contains a symlink")
    if base.digest(im4p("DeviceTree")) != DT_IM4P_SHA:
        raise RuntimeError("normal-sep DeviceTree IM4P changed")
    if base.digest(im4p("SEP")) != SEP_IM4P_SHA:
        raise RuntimeError("SEP IM4P changed")
    for name in NAMES:
        source = SOURCE / f"{name}.img4"
        old_roundtrip = EXTRACTED / name / f"{name}.resigned-old.img4"
        if not im4p(name).is_file() or not old_roundtrip.is_file() or source.read_bytes() != old_roundtrip.read_bytes():
            raise RuntimeError(f"saved-ticket roundtrip failed: {name}")
    check_ticket_digests(base.WORK / "apticket.im4m")
    context, build_identity, ecid = base.context_and_identity()
    context.state = STATE
    if not (base.ROOT / ".venv/bin/python3").is_file() or not (base.ROOT / "tools/usbliter8ctl").is_file():
        raise RuntimeError("project transport missing")
    if not (base.ROOT / ".build/release/liter8").is_file():
        raise RuntimeError("release Liter8 missing")
    return context, build_identity, ecid


def sign_unsent(ticket: Path) -> None:
    document = json.loads((STAGING / "liter8-boot.json").read_text())
    for name in NAMES:
        pending = STAGING / f"{name}.pending.img4"
        if pending.exists():
            raise RuntimeError(f"pending {name} already exists")
        base.command([base.ROOT / ".build/release/liter8", "img4", "create", im4p(name), ticket, pending])
        verify_dir = STATE / "verify" / name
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
    print("all 15 unsent IMG4 members signed and round-tripped", flush=True)


def send(irecovery: str, name: str, action: str) -> None:
    base.command([irecovery, "-f", STAGING / name], timeout=180)
    base.command([irecovery, "-c", action])
    print(f"uploaded {name}", flush=True)


def boot() -> None:
    context, build_identity, expected_ecid = preflight()
    if STAGING.exists() or STATE.exists():
        raise RuntimeError("research output already exists")
    shutil.copytree(SOURCE, STAGING)
    STATE.mkdir(parents=True, exist_ok=False)
    os.environ["TMPDIR"] = str(STATE)
    irecovery = shutil.which("irecovery")
    if irecovery is None:
        raise RuntimeError("irecovery unavailable")
    initial = base.fresh_ticket._query(irecovery)
    if (initial.get("MODE") != "DFU" or initial.get("PWND") != "usbliter8"
            or int(initial.get("CPID", "0"), 0) != 0x8030
            or int(initial.get("ECID", "0"), 0) != expected_ecid):
        raise RuntimeError("wrong pwnDFU target")
    print("stage 1: iBSS", flush=True)
    base.command([base.ROOT / ".venv/bin/python3", base.ROOT / "tools/usbliter8ctl", "boot", STAGING / "iBSS.raw"])
    time.sleep(3)
    print("stage 2: existing iBEC", flush=True)
    send(irecovery, "iBEC.img4", "go")
    time.sleep(2)
    live = base.fresh_ticket.read_device_identity(irecovery, wait_seconds=120)
    if live["ecid"] != expected_ecid or live["sep_nonce"] is None:
        raise RuntimeError("post-iBEC target or SEP nonce mismatch")
    with base.fresh_ticket.managed_tss_proxy(context, euicc_retry=False, publish=False) as proxy:
        base.fresh_ticket.request_ticket(context, proxy_url=proxy, build_identity=build_identity,
                                         identity=live, mode="normal")
    ticket = STATE / "boot/apticket.im4m"
    base.verify_fresh_ticket(ticket, live, context)
    check_ticket_digests(ticket)
    sign_unsent(ticket)
    print("stage 3: passthrough firmware", flush=True)
    base.command([irecovery, "-c", "bgcolor 0 191 255"])
    for name, action, pause in base.SEQUENCE:
        if (STAGING / name).is_file():
            send(irecovery, name, action)
            if pause:
                time.sleep(pause)
    time.sleep(2)
    print("stage 5: corrected DeviceTree, SEP, kernel", flush=True)
    send(irecovery, "DeviceTree.img4", "devicetree")
    send(irecovery, "SEP.img4", "rsepfirmware")
    base.command([irecovery, "-f", STAGING / "Kernelcache.img4"], timeout=180)
    if base.fresh_ticket.read_device_identity(irecovery) != live:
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
            print("exact-build corrected-DT full-chain host preflight passed")
        else:
            boot()
    except Exception as error:
        print(f"probe failed: {type(error).__name__}", file=sys.stderr)
        raise SystemExit(1)
