#!/usr/bin/env python3
"""24C101 n104ap: compare ROM acceptance with reissued saved-nonce ticket.

This exact-build experiment uses the device-tested real SEPFW writer carrier
and the nonterminal Booter error-continuation kernel. The TSS ticket has
the same BNCH/snon and image digests as the saved ACK ticket but different
srvc/srvn/signature. --prepare is host-only; --boot requires operator
direction and usbliter8 pwnDFU. It does not erase or write Preboot.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import fresh_sepi_sepfw_writer_probe as writer


ROOT = writer.base.ROOT
PRIVATE = writer.PRIVATE_LINEAGE
STAGING = PRIVATE / "Ramdisk.reissued-saved-nonce-sepfw.pending"
STATE = PRIVATE / "reissued-saved-nonce-sepfw-state"
REISSUED = PRIVATE / "saved-nonce-tss-comparison/boot/apticket.im4m"
REISSUED_SHA256 = "693725db6777014c2438162e3ebe4b91cadff683f46a25aaff267b7a1c8f8d00"
SAVED = writer.base.WORK / "apticket.im4m"
SAVED_SHA256 = "e05bb67b6a89c4bc9f19ed13d3e68e2869135cb579b8e5d41ad790a3ea862f6d"


def configure() -> None:
    writer.configure_saved()
    writer.STAGING = writer.generic.STAGING = writer.prior.STAGING = STAGING
    writer.STATE = writer.generic.STATE = writer.prior.STATE = STATE


def info(path: Path) -> dict:
    result = subprocess.run(
        ["ipsw", "img4", "im4m", "info", "--json", str(path)],
        capture_output=True, text=True, check=True, timeout=45,
    )
    return json.loads(result.stdout)


def ticket_guard() -> None:
    if (writer.base.digest(SAVED) != SAVED_SHA256
            or writer.base.digest(REISSUED) != REISSUED_SHA256):
        raise RuntimeError("saved or reissued ticket changed")
    old, new = info(SAVED), info(REISSUED)
    old_properties, properties = old["properties"], new["properties"]
    if (old_properties["ECID"] != properties["ECID"]
            or old_properties["BNCH"] != properties["BNCH"]
            or old_properties["snon"] != properties["snon"]
            or old["images"] != new["images"]
            or old["certificate_chain"] != new["certificate_chain"]
            or any(old.get(key) != new.get(key)
                   for key in (old.keys() | new.keys()) - {"properties", "signature"})
            or sorted(key for key in old_properties.keys() | properties.keys()
                      if old_properties.get(key) != properties.get(key)) != ["srvc", "srvn"]
            or old.get("signature") == new.get("signature")):
        raise RuntimeError("reissued ticket is not the controlled comparison")
    context, _, ecid = writer.base.context_and_identity()
    if properties["ECID"] != ecid:
        raise RuntimeError("reissued ticket ECID differs from exact device context")
    writer.generic.check_sepi_digest(REISSUED)
    writer.prior.check_ticket_digests(REISSUED)
    subprocess.run(
        ["ipsw", "img4", "im4m", "verify", "--build-manifest",
         str(context.source / "BuildManifest.plist"), str(REISSUED)],
        capture_output=True, check=True, timeout=45,
    )


def prepare() -> None:
    configure()
    writer.preflight()
    ticket_guard()
    shutil.copytree(writer.prior.SOURCE, STAGING)
    STATE.mkdir(parents=True, exist_ok=False)
    os.environ["TMPDIR"] = str(STATE)
    writer.prior.sign_members(REISSUED, writer.prior.NAMES, "reissued")
    writer.replace_signed_ibec(REISSUED)
    writer.replace_signed_clean_kernel(REISSUED, "reissued")
    writer.generic.sign_sepi(REISSUED, "reissued")
    writer.base.check_set(STAGING)
    report = {
        "ticket_sha256": REISSUED_SHA256,
        "manifest_sha256": writer.base.digest(STAGING / "liter8-boot.json"),
        "patched_ibec_im4p_sha256": writer.base.digest(writer.PATCHED_IBEC),
        "clean_kernel_im4p_sha256": writer.base.digest(writer.CLEAN_KERNEL),
        "source_manifest_sha256": writer.base.digest(writer.prior.SOURCE / "liter8-boot.json"),
        "booted": False,
    }
    (STATE / "prepared.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps(report, indent=2, sort_keys=True), flush=True)


def check_prepared() -> int:
    configure()
    ticket_guard()
    report = json.loads((STATE / "prepared.json").read_text())
    if (report.get("ticket_sha256") != REISSUED_SHA256
            or report.get("booted") is not False
            or report.get("manifest_sha256") != writer.base.digest(STAGING / "liter8-boot.json")
            or report.get("patched_ibec_im4p_sha256") != writer.base.digest(writer.PATCHED_IBEC)
            or report.get("clean_kernel_im4p_sha256") != writer.base.digest(writer.CLEAN_KERNEL)
            or report.get("source_manifest_sha256") != writer.base.digest(writer.prior.SOURCE / "liter8-boot.json")
            or writer.PATCHED_IBEC.read_bytes() != writer.patched_ibec_bytes()
            or writer.base.digest(writer.CLEAN_KERNEL) != writer.CLEAN_KERNEL_SHA256):
        raise RuntimeError("prepared boot set or exact firmware changed")
    writer.base.check_set(STAGING)
    _, _, ecid = writer.base.context_and_identity()
    return ecid


def boot() -> None:
    expected_ecid = check_prepared()
    irecovery = shutil.which("irecovery")
    if irecovery is None:
        raise RuntimeError("irecovery unavailable")
    initial = writer.base.fresh_ticket._query(irecovery)
    if (initial.get("MODE") != "DFU" or initial.get("PWND") != "usbliter8"
            or int(initial.get("CPID", "0"), 0) != 0x8030
            or int(initial.get("BDID", "0"), 0) != 4
            or int(initial.get("ECID", "0"), 0) != expected_ecid):
        raise RuntimeError("wrong pwnDFU target")

    os.environ["TMPDIR"] = str(STATE)
    writer.base.command([
        ROOT / ".venv/bin/python3", ROOT / "tools/usbliter8ctl", "boot", STAGING / "iBSS.raw",
    ])
    time.sleep(3)
    before = writer.base.fresh_ticket.read_device_identity(irecovery, wait_seconds=120)
    if before["ecid"] != expected_ecid or before["sep_nonce"] is None:
        raise RuntimeError("iBSS target or SEP nonce changed")
    old = info(SAVED)["properties"]
    matches = {
        "ap_nonce_match": base64.b64decode(old["BNCH"], validate=True)
        == bytes.fromhex(before["ap_nonce"]),
        "sep_nonce_match": base64.b64decode(old["snon"], validate=True)
        == bytes.fromhex(before["sep_nonce"]),
    }
    (STATE / "nonce-match.json").write_text(json.dumps(matches, indent=2) + "\n")
    if any(matches.values()):
        raise RuntimeError("saved nonce unexpectedly matches live nonce; comparison would be ambiguous")

    writer.prior.send(irecovery, "iBEC.img4", "go")
    time.sleep(2)
    after = writer.base.fresh_ticket.read_device_identity(irecovery, wait_seconds=120)
    if (after["ecid"] != expected_ecid or after["sep_nonce"] is None
            or (before["ap_nonce"], before["sep_nonce"])
            != (after["ap_nonce"], after["sep_nonce"])):
        raise RuntimeError("AP or SEP nonce changed after iBEC")
    writer.base.check_set(STAGING)
    writer.base.command([irecovery, "-c", "bgcolor 0 191 255"])
    for name, action, pause in writer.base.SEQUENCE:
        if (STAGING / name).is_file():
            writer.prior.send(irecovery, name, action)
            if pause:
                time.sleep(pause)
    writer.prior.send(irecovery, "DeviceTree.img4", "devicetree")
    writer.send_sepi_and_check_command(irecovery)
    writer.base.command([irecovery, "-f", STAGING / "Kernelcache.img4"], timeout=180)
    if writer.base.fresh_ticket.read_device_identity(irecovery) != after:
        raise RuntimeError("AP or SEP nonce changed before bootx")
    report_path = STATE / "prepared.json"
    report = json.loads(report_path.read_text())
    report["booted"] = True
    report_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    status = writer.base.command([irecovery, "-c", "bootx"], allow_disconnect=True)
    print(f"reissued saved-nonce bootx sent; host exit {status}; Serialis determines ROM result", flush=True)


if __name__ == "__main__":
    if len(sys.argv) != 2 or sys.argv[1] not in ("--prepare", "--boot"):
        raise SystemExit("usage: reissued_saved_nonce_sepfw_probe.py --prepare|--boot")
    if sys.argv[1] == "--prepare":
        prepare()
    else:
        boot()
