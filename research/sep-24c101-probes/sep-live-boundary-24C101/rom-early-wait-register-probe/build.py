#!/usr/bin/env python3
"""Build a terminal read of the exact ROM's earlier handoff predicates.

The A28 probe is confined to 24C101/n104ap and the already tested A27
timer cave. It maps the DeviceTree-backed AP page, only reads two words,
and traps. No normal resolver or production path uses it.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import struct
import subprocess
from pathlib import Path


ROOT = Path(__file__).resolve().parents[4]
WORK = ROOT / ".ios2731/sep-research/sep-live-boundary-24C101/rom-early-wait-register-probe"
A27 = ROOT / ".ios2731/sep-research/sep-live-boundary-24C101/rom-handoff-register-probe"
SOURCE = A27 / "kernelcache.A27.rom-handoff-read.24C101.raw"
TEMPLATE = A27 / "kernelcache.A27.rom-handoff-read.24C101.im4p"
BASE_SET = A27 / "Ramdisk.A27.rom-handoff-read.host-preflight"
SET = WORK / "Ramdisk.A28.rom-early-wait-read.host-preflight"
RAW = WORK / "kernelcache.A28.rom-early-wait-read.24C101.raw"
IM4P = WORK / "kernelcache.A28.rom-early-wait-read.24C101.im4p"
IMG4 = WORK / "kernelcache.A28.rom-early-wait-read.24C101.img4"
ROUNDTRIP = WORK / "kernelcache.A28.roundtrip.raw"
EMBEDDED = WORK / "embedded-ticket.im4m"
RECORD = WORK / "record.json"
TICKET = ROOT / ".ios2731/apticket.im4m"
LITER8 = ROOT / ".build/release/liter8"

SOURCE_SHA256 = "d775544a0119c9b588dfec1d464292ec2adda06f06d9b78ed255c3a7aa8e144f"
BASE_MANIFEST_SHA256 = "6bf462bf6d74c0d0295339ce5c7366f178b4c1d1cce00446d047d8b38c33650f"
DT_SHA256 = "fac4066a75671c2a5b8295b3709f8dc3f32c01e1c047756c1629ce190aba4f50"
PREIMAGE_SHA256 = "561f51240c0d7ad861008aabebb248e5e76b9c54c80e5c90d67416211229c941"
ML_IO_MAP_BYTES = bytes.fromhex("e2008052630080520400805262e3ff17")
KERNEL_BASE = 0xFFFFFFF007004000
CAVE = 0xFFFFFFF0091A5A68
TRAP = CAVE + 0x78
PATCH = CAVE + 0x50
ML_IO_MAP = 0xFFFFFFF00A3AADF4


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(8 * 1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_set(directory: Path, expected_manifest: str | None = None, expected_sep: bool = True) -> dict:
    manifest = directory / "liter8-boot.json"
    if expected_manifest and sha256(manifest) != expected_manifest:
        raise SystemExit("exact-build manifest hash mismatch")
    obj = json.loads(manifest.read_text())
    if ((obj.get("schema"), obj.get("profileID"), obj.get("mode")) !=
            (1, "iphone12,1-n104ap-24C101", "normal")
            or (expected_sep and obj.get("withSep") is not True)
            or (not expected_sep and (obj.get("withSep") not in (None, False)
                                      or obj.get("kernelPlan") != "boot-jit"))):
        raise SystemExit("wrong 24C101/n104ap boot-set identity")
    if len(obj["artifacts"]) != 19:
        raise SystemExit("expected 19 boot artifacts")
    for name, item in obj["artifacts"].items():
        p = directory / name
        if not p.is_file() or p.stat().st_size != item["bytes"] or sha256(p) != item["sha256"]:
            raise SystemExit(f"artifact hash mismatch: {name}")
    return obj


def encode_bl(site: int, target: int) -> bytes:
    delta = target - site
    if delta % 4 or not -(1 << 27) <= delta < (1 << 27):
        raise SystemExit("ml_io_map BL target out of range")
    return struct.pack("<I", 0x94000000 | ((delta // 4) & 0x3FFFFFF))


def encode_cbz_x(site: int, target: int, register: int) -> bytes:
    delta = target - site
    if delta % 4 or not -(1 << 20) <= delta < (1 << 20):
        raise SystemExit("trap CBZ target out of range")
    return struct.pack("<I", 0xB4000000 | (((delta // 4) & 0x7FFFF) << 5) | register)


def run(*args: Path | str) -> None:
    subprocess.run([str(a) for a in args], cwd=ROOT, capture_output=True, check=True)


def main() -> None:
    if sha256(SOURCE) != SOURCE_SHA256:
        raise SystemExit("device-tested A27 source hash mismatch")
    base = verify_set(BASE_SET, BASE_MANIFEST_SHA256)
    if sha256(BASE_SET / "DeviceTree.img4") != DT_SHA256:
        raise SystemExit("DeviceTree with AP 0x3d2bc000 reg changed")
    if any(p.exists() for p in (RAW, IM4P, IMG4, ROUNDTRIP, EMBEDDED, RECORD, SET)):
        raise SystemExit("A28 output exists; preserving it")
    if not all(p.is_file() for p in (TEMPLATE, TICKET, LITER8)):
        raise SystemExit("missing exact-build packaging input")
    with SOURCE.open("rb") as f:
        f.seek(ML_IO_MAP - KERNEL_BASE)
        ml_io_map_bytes = f.read(len(ML_IO_MAP_BYTES))
        f.seek(PATCH - KERNEL_BASE)
        before = f.read(40)
        f.seek(TRAP - KERNEL_BASE)
        trap = f.read(4)
    if ml_io_map_bytes != ML_IO_MAP_BYTES:
        raise SystemExit("exact-kernel ml_io_map wrapper mismatch")
    if hashlib.sha256(before).hexdigest() != PREIMAGE_SHA256 or trap != bytes.fromhex("c04421d4"):
        raise SystemExit("A27 timer cave preimage/trap mismatch")

    # The wrapper at ML_IO_MAP passes (phys, 0x4000, WIMG_IO=7,
    # VM_PROT_DEFAULT=3, unmappable=false) to the exact kernel's io_map.
    # The A27 processor/vtable guards before PATCH are retained. Its W2/W4
    # values may be clobbered by the call and must be ignored at the trap.
    replacement = b"".join((
        bytes.fromhex("000098d2"),                 # mov x0, #0xc000
        bytes.fromhex("60a5a7f2"),                 # movk x0, #0x3d2b, lsl #16
        bytes.fromhex("010088d2"),                 # mov x1, #0x4000
        encode_bl(PATCH + 0x0C, ML_IO_MAP),         # ml_io_map(0x3d2bc000, 0x4000)
        bytes.fromhex("61008052"),                 # mov w1, #3: mapping failed
        encode_cbz_x(PATCH + 0x14, TRAP, 0),       # null map: trap, no MMIO read
        bytes.fromhex("090440b9"),                 # ldr w9, [x0, #4]: ROM magic wait
        bytes.fromhex("0a1040b9"),                 # ldr w10, [x0, #0x10]: ROM bit30 wait
        bytes.fromhex("01008052"),                 # mov w1, #0: valid read
        bytes.fromhex("63de40b9"),                 # ldr w3, [x19, #0xdc]: manager state
    ))
    assert len(replacement) == len(before) == 40
    WORK.mkdir(parents=True, exist_ok=True, mode=0o700)
    run("cp", "-c", SOURCE, RAW)
    with RAW.open("r+b") as f:
        f.seek(PATCH - KERNEL_BASE)
        f.write(replacement)
    with RAW.open("rb") as f:
        f.seek(PATCH - KERNEL_BASE)
        if f.read(40) != replacement:
            raise SystemExit("A28 patched cave readback mismatch")
    run(LITER8, "im4p", "repack", TEMPLATE, RAW, IM4P)
    run(LITER8, "im4p", "extract", IM4P, ROUNDTRIP)
    if sha256(ROUNDTRIP) != sha256(RAW):
        raise SystemExit("A28 IM4P roundtrip mismatch")
    ROUNDTRIP.unlink()
    run(LITER8, "img4", "create", IM4P, TICKET, IMG4, "--fourcc", "rkrn")
    run(LITER8, "img4", "extract-manifest", IMG4, EMBEDDED)
    if EMBEDDED.read_bytes() != TICKET.read_bytes():
        raise SystemExit("embedded saved ticket mismatch")
    run("cp", "-cR", BASE_SET, SET)
    run("cp", "-c", IMG4, SET / "Kernelcache.img4")
    base["artifacts"]["Kernelcache.img4"] = {"bytes": IMG4.stat().st_size, "sha256": sha256(IMG4)}
    (SET / "liter8-boot.json").write_text(json.dumps(base, sort_keys=True, indent=2) + "\n")
    verify_set(SET)
    record = {
        "target": "24C101 n104ap only, terminal read-only timer diagnostic",
        "sourceSHA256": SOURCE_SHA256,
        "rawSHA256": sha256(RAW),
        "kernelIMG4SHA256": sha256(IMG4),
        "manifestSHA256": sha256(SET / "liter8-boot.json"),
        "patch": {"rawOffset": hex(PATCH - KERNEL_BASE), "unslidVA": hex(PATCH),
                  "before": before.hex(), "after": replacement.hex(),
                  "mlIoMapVA": hex(ML_IO_MAP), "unchangedTrapVA": hex(TRAP)},
        "registers": {"W1": "0 valid, 1 null processor, 2 non-V4, 3 null IO map",
                      "W9": "AP 0x3d2bc004 only if W1=0; ROM waits for 0xa050c030",
                      "W10": "AP 0x3d2bc010 only if W1=0; ROM waits for bit30",
                      "W3": "manager state if W1=0; W0/W2/W4 may be clobbered by ml_io_map"},
        "limit": "Late register state does not alone prove ROM PC or latch semantics.",
    }
    RECORD.write_text(json.dumps(record, indent=2) + "\n")
    print(json.dumps({"set": str(SET), "manifestSHA256": record["manifestSHA256"],
                      "rawSHA256": record["rawSHA256"], "members": 19}))


if __name__ == "__main__":
    main()
