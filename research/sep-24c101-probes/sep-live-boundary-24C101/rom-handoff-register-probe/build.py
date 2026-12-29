#!/usr/bin/env python3
"""Package a terminal 24C101 SEP ROM handoff-register snapshot.

This research-only probe extends the device-tested A25v2 timer trap. It
replaces the earlier lock snapshot with read-only MMIO+0x44/+0x4c reads.
It neither changes the active boot set nor boots a device.
"""

from __future__ import annotations

import hashlib
import json
import struct
import subprocess
from pathlib import Path


ROOT = Path(__file__).resolve().parents[4]
WORK = ROOT / ".ios2731/sep-research/sep-live-boundary-24C101/rom-handoff-register-probe"
V2 = ROOT / ".ios2731/sep-research/sep-live-boundary-24C101/timeout-mmio-probe/v2"
SOURCE = V2 / "kernelcache.A25v2-timer-guard-reasons.24C101.raw"
TEMPLATE = V2 / "kernelcache.A25v2-timer-guard-reasons.24C101.im4p"
BASE_SET = V2 / "Ramdisk.A25v2.timer-guard-reasons.host-preflight"
SET = WORK / "Ramdisk.A27.rom-handoff-read.host-preflight"
RAW = WORK / "kernelcache.A27.rom-handoff-read.24C101.raw"
IM4P = WORK / "kernelcache.A27.rom-handoff-read.24C101.im4p"
IMG4 = WORK / "kernelcache.A27.rom-handoff-read.24C101.img4"
ROUNDTRIP = WORK / "kernelcache.A27.roundtrip.raw"
EMBEDDED = WORK / "embedded-ticket.im4m"
RECORD = WORK / "record.json"
TICKET = ROOT / ".ios2731/apticket.im4m"
LITER8 = ROOT / ".build/release/liter8"
SOURCE_SHA256 = "19ac1687212cae24c3c2a50bc4b5322368d3f78a09192e2ad619da019ece9189"
BASE_MANIFEST_SHA256 = "30f562abfc51a350e478f2234edf2a65d3d22e1bbdadfd3e837c8709d325f9be"
PREIMAGE_SHA256 = "b47b1595109034debdee8f5a4d1f7889aec079458b58ddc455850a0c6b2c4261"
PATCH_OFFSET = 0x21A1AB8  # V2 timer cave +0x50, raw KC payload offset.
TRAP_OFFSET = 0x21A1AE0  # Existing BRK #0xa26, unchanged.
KERNEL_BASE = 0xFFFFFFF007004000


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(8 * 1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def run(*args: Path | str) -> None:
    subprocess.run([str(a) for a in args], cwd=ROOT, check=True, capture_output=True)


def clone(src: Path, dst: Path) -> None:
    run("cp", "-c", src, dst)


def cbz_x(site: int, target: int, register: int) -> bytes:
    delta = target - site
    assert delta % 4 == 0 and -(1 << 20) <= delta < (1 << 20)
    return struct.pack("<I", 0xB4000000 | (((delta // 4) & 0x7FFFF) << 5) | register)


def verify_set(directory: Path, expected_manifest: str | None = None, expected_sep: bool = True) -> dict:
    manifest = directory / "liter8-boot.json"
    if expected_manifest and sha256(manifest) != expected_manifest:
        raise SystemExit("base manifest hash mismatch")
    obj = json.loads(manifest.read_text())
    if ((obj.get("schema"), obj.get("profileID"), obj.get("mode")) !=
            (1, "iphone12,1-n104ap-24C101", "normal")
            or (expected_sep and obj.get("withSep") is not True)
            or (not expected_sep and (obj.get("withSep") not in (None, False)
                                      or obj.get("kernelPlan") != "boot-jit"))):
        raise SystemExit("wrong exact-build boot-set identity")
    if len(obj["artifacts"]) != 19:
        raise SystemExit("expected 19 boot artifacts")
    for name, item in obj["artifacts"].items():
        p = directory / name
        if not p.is_file() or p.stat().st_size != item["bytes"] or sha256(p) != item["sha256"]:
            raise SystemExit(f"artifact hash mismatch: {name}")
    return obj


def main() -> None:
    if sha256(SOURCE) != SOURCE_SHA256:
        raise SystemExit("device-tested A25v2 raw hash mismatch")
    base = verify_set(BASE_SET, BASE_MANIFEST_SHA256)
    if any(p.exists() for p in (RAW, IM4P, IMG4, ROUNDTRIP, EMBEDDED, RECORD, SET)):
        raise SystemExit("A27 output exists; preserving it")
    if not LITER8.is_file() or not TEMPLATE.is_file() or not TICKET.is_file():
        raise SystemExit("missing exact-build packaging input")
    WORK.mkdir(parents=True, exist_ok=True, mode=0o700)

    # All branch-on-guard-failure paths retain the existing trap at +0x78.
    # +0x44/+0x4c are inside the exact DT's 0x10000-byte SEP MMIO window.
    # The A25v2 vtable and map-pointer guards are unchanged. W9/W10 are
    # meaningful only when W1=0; invalid guards trap before either read.
    replacement = b"".join((
        bytes.fromhex("81008052"),  # mov w1, #4: null map reason
        bytes.fromhex("a88040f9"),  # ldr x8, [x5, #0x100]: V4 MMIO map
        cbz_x(PATCH_OFFSET + 8, TRAP_OFFSET, 8),
        bytes.fromhex("094540b9"),  # ldr w9, [x8, #0x44]: ROM start/control
        bytes.fromhex("0a4d40b9"),  # ldr w10, [x8, #0x4c]: ROM wait predicate
        bytes.fromhex("08214091"),  # add x8, x8, #8, lsl #12
        bytes.fromhex("000d41b9"),  # ldr w0, [x8, #0x10c]: OUTBOX_CTRL
        bytes.fromhex("01008052"),  # mov w1, #0: valid map snapshot
        bytes.fromhex("1f2003d5"),  # nop
        bytes.fromhex("1f2003d5"),  # nop; existing BRK follows
    ))
    assert len(replacement) == 40
    with SOURCE.open("rb") as f:
        f.seek(PATCH_OFFSET)
        before = f.read(44)
    if hashlib.sha256(before).hexdigest() != PREIMAGE_SHA256 or before[-4:] != bytes.fromhex("c04421d4"):
        raise SystemExit("A25v2 cave preimage/trap mismatch")
    clone(SOURCE, RAW)
    with RAW.open("r+b") as f:
        f.seek(PATCH_OFFSET)
        f.write(replacement)
    with RAW.open("rb") as f:
        f.seek(PATCH_OFFSET)
        if f.read(44) != replacement + before[-4:]:
            raise SystemExit("patched cave readback mismatch")

    run(LITER8, "im4p", "repack", TEMPLATE, RAW, IM4P)
    run(LITER8, "im4p", "extract", IM4P, ROUNDTRIP)
    if sha256(ROUNDTRIP) != sha256(RAW):
        raise SystemExit("IM4P payload roundtrip mismatch")
    ROUNDTRIP.unlink()
    run(LITER8, "img4", "create", IM4P, TICKET, IMG4, "--fourcc", "rkrn")
    run(LITER8, "img4", "extract-manifest", IMG4, EMBEDDED)
    if EMBEDDED.read_bytes() != TICKET.read_bytes():
        raise SystemExit("embedded IM4M mismatch")

    SET.mkdir(mode=0o700)
    for name in base["artifacts"]:
        clone(IMG4 if name == "Kernelcache.img4" else BASE_SET / name, SET / name)
    base["artifacts"]["Kernelcache.img4"] = {"bytes": IMG4.stat().st_size, "sha256": sha256(IMG4)}
    (SET / "liter8-boot.json").write_text(json.dumps(base, sort_keys=True, indent=2) + "\n")
    verify_set(SET)
    record = {
        "target": "24C101 n104ap only, terminal read-only timer diagnostic",
        "sourceSHA256": SOURCE_SHA256,
        "rawSHA256": sha256(RAW),
        "kernelIMG4SHA256": sha256(IMG4),
        "manifestSHA256": sha256(SET / "liter8-boot.json"),
        "patch": {"rawOffset": hex(PATCH_OFFSET), "unslidVA": hex(KERNEL_BASE + PATCH_OFFSET),
                  "before": before[:40].hex(), "after": replacement.hex(),
                  "unchangedTrapRawOffset": hex(TRAP_OFFSET)},
        "registers": {"W1": "0 valid, 1 null processor, 2 non-V4, 4 null map",
                      "W9": "SEP MMIO+0x44 only if W1=0",
                      "W10": "SEP MMIO+0x4c only if W1=0",
                      "W0": "OUTBOX_CTRL only if W1=0",
                      "W2": "Booter status", "W3": "manager state", "W4": "actual power"},
        "limit": "One late register snapshot cannot alone prove the ROM PC or reset semantics.",
    }
    RECORD.write_text(json.dumps(record, indent=2) + "\n")
    print(json.dumps({"set": str(SET), "manifestSHA256": record["manifestSHA256"],
                      "rawSHA256": record["rawSHA256"], "members": 19}))


if __name__ == "__main__":
    main()
