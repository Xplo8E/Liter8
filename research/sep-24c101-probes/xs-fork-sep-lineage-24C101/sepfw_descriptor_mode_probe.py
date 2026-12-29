#!/usr/bin/env python3
"""Capture the real iBEC SEPFW tuple and final kernel opcode-6 mode.

Research-only, exact 24C101 n104ap saved-ticket carrier. The iBEC hook
prints five words and returns. The kernel traps after filling opcode 6 and
before sending it. --preflight is host-only; --boot requires pwnDFU.
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import shutil
import struct
import subprocess
from pathlib import Path

import fresh_sepi_sepfw_writer_probe as carrier


ROOT = carrier.base.ROOT
WORK = ROOT / ".ios2731/sep-research/xs-fork-sep-lineage-24C101/descriptor-mode-24C101"
HOST = WORK / "host-preflight"
STAGING = WORK / "Ramdisk.saved-sepi-descriptor-mode.pending"
STATE = WORK / "saved-sepi-descriptor-mode-state"
ASSEMBLY = Path(__file__).with_name("sepfw_descriptor_mode_hook.S")
OBJECT = WORK / "descriptor-hook.o"
HOOK_BINARY = WORK / "descriptor-hook.bin"
KERNEL = WORK / "Kernelcache.mode-byte-trap.im4p"
IBEC = HOST / "iBEC.sepfw-descriptor-print.im4p"
RECORD = WORK / "record.json"
SERIALIS = Path(
    "/Users/vinay/Library/Application Support/Serialis/Sessions/"
    "2026-12-27_17-03-35/capture.raw"
)

BASE_IBEC_SHA256 = "8091cf55b98be5149aced70b7741840a206999d750339e8783e5bc6ad74c8895"
BASE_KERNEL_SHA256 = "3e4ff9fbb3f6f1691feb50bae473ac484b5054adb73b2e0975aee457c45734c5"
IBEC_HEADER = 40
KERNEL_HEADER = 56
WRITER_BRANCH = 0xCA4AC
CAVE = 0xD1380
CAVE_LIMIT = 0xD14C0
PRINTER = 0xAC3D4
WRITER_EPILOGUE = 0xCA388
MODE_SITE = 0x219A178
BRK_SITE = 0x219A17C
NOP = bytes.fromhex("1f2003d5")


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def branch(source: int, target: int, *, link: bool) -> bytes:
    delta = target - source
    if delta % 4 or not -(1 << 27) <= delta < (1 << 27):
        raise RuntimeError("branch outside ARM64 immediate range")
    opcode = 0x94000000 if link else 0x14000000
    return struct.pack("<I", opcode | ((delta >> 2) & 0x3FFFFFF))


def assemble_hook(create: bool) -> bytes:
    if create:
        if HOOK_BINARY.exists() or OBJECT.exists():
            raise RuntimeError("existing hook build output; preserving it")
        llvm_mc = shutil.which("llvm-mc")
        objcopy = shutil.which("llvm-objcopy")
        if not llvm_mc or not objcopy:
            raise RuntimeError("llvm-mc or llvm-objcopy unavailable")
        # llvm-objcopy emits the Mach-O container unchanged with -O binary;
        # ELF makes the extracted .text bytes unambiguous.
        subprocess.run([llvm_mc, "-triple=aarch64-linux-gnu", "-filetype=obj",
                        "-o", str(OBJECT), str(ASSEMBLY)], check=True, capture_output=True)
        subprocess.run([objcopy, "-O", "binary", str(OBJECT), str(HOOK_BINARY)],
                       check=True, capture_output=True)
    elif not OBJECT.is_file() or not HOOK_BINARY.is_file():
        raise RuntimeError("preflighted hook build is missing")
    hook = bytearray(HOOK_BINARY.read_bytes())
    if len(hook) > CAVE_LIMIT - CAVE or hook.count(NOP) != 2:
        raise RuntimeError("unexpected iBEC hook layout")
    first = hook.index(NOP)
    second = hook.index(NOP, first + 4)
    if (first, second) != (28, 48):
        raise RuntimeError("iBEC hook instruction offsets changed")
    hook[first:first + 4] = branch(CAVE + first, PRINTER, link=True)
    hook[second:second + 4] = branch(CAVE + second, WRITER_EPILOGUE, link=False)
    if b"L8SEPFW %016llx" not in hook:
        raise RuntimeError("descriptor format missing")
    return bytes(hook)


def configure(create: bool) -> None:
    carrier.configure_saved()
    source_ibec = carrier.PATCHED_IBEC.read_bytes()
    source_kernel = carrier.CLEAN_KERNEL.read_bytes()
    if digest(source_ibec) != BASE_IBEC_SHA256 or digest(source_kernel) != BASE_KERNEL_SHA256:
        raise RuntimeError("device-tested carrier or kernel hash changed")
    if source_ibec[IBEC_HEADER + WRITER_BRANCH:IBEC_HEADER + WRITER_BRANCH + 4] != bytes.fromhex("b7ffff17"):
        raise RuntimeError("SEPFW writer return branch changed")
    if any(source_ibec[IBEC_HEADER + CAVE:IBEC_HEADER + CAVE_LIMIT]):
        raise RuntimeError("iBEC second RX cave is occupied")
    original_mode = source_kernel[KERNEL_HEADER + MODE_SITE:KERNEL_HEADER + BRK_SITE + 4]
    if original_mode != bytes.fromhex("a8a60239b00240f9"):
        raise RuntimeError("Booter opcode-6 preimage changed")
    if STAGING.exists() or STATE.exists():
        raise RuntimeError("diagnostic output already exists; preserving it")

    if create:
        WORK.mkdir(parents=True, exist_ok=True, mode=0o700)
        if RECORD.exists() or KERNEL.exists() or HOST.exists():
            raise RuntimeError("diagnostic host artifact already exists; preserving it")
    elif not RECORD.is_file() or not KERNEL.is_file() or not HOST.is_dir():
        raise RuntimeError("preflighted host artifact is missing")
    hook = assemble_hook(create)
    ibec = bytearray(source_ibec)
    ibec[IBEC_HEADER + WRITER_BRANCH:IBEC_HEADER + WRITER_BRANCH + 4] = branch(WRITER_BRANCH, CAVE, link=False)
    ibec[IBEC_HEADER + CAVE:IBEC_HEADER + CAVE + len(hook)] = hook
    mode = bytearray(source_kernel)
    # LDRB W8,[SP,#0x43]; BRK #0xa29. W8 becomes the final opcode-6 byte.
    mode[KERNEL_HEADER + MODE_SITE:KERNEL_HEADER + BRK_SITE + 4] = bytes.fromhex("e80f4139204521d4")
    if create:
        KERNEL.write_bytes(mode)
    elif KERNEL.read_bytes() != mode:
        raise RuntimeError("preflighted kernel changed")

    # carrier's previously verified signing/boot path, redirected to this
    # isolated output. Its own preflight still checks source/manifest hashes.
    carrier.HOST = HOST
    carrier.PATCHED_IBEC = IBEC
    carrier.CLEAN_KERNEL = KERNEL
    carrier.CLEAN_KERNEL_SHA256 = digest(mode)
    carrier.STAGING = STAGING
    carrier.STATE = STATE
    carrier.generic.STAGING = carrier.prior.STAGING = STAGING
    carrier.generic.STATE = carrier.prior.STATE = STATE
    extra = tuple(i for i in range(KERNEL_HEADER + MODE_SITE, KERNEL_HEADER + BRK_SITE + 4)
                  if source_kernel[i] != mode[i])
    carrier.TRAP_DIFFERENCES = tuple(sorted(carrier.TRAP_DIFFERENCES + extra))
    carrier.patched_ibec_bytes = lambda: bytes(ibec)

    record = {
        "target": "24C101 n104ap iBEC SEPFW writer + kernel opcode-6 mode",
        "assemblySHA256": digest(ASSEMBLY.read_bytes()),
        "ibecSHA256": digest(ibec), "kernelSHA256": digest(mode),
        "writerBranch": hex(WRITER_BRANCH), "iBECCave": hex(CAVE),
        "iBECHookBytes": len(hook), "kernelTrap": hex(BRK_SITE),
        "kernelPreimage": original_mode.hex(), "kernelPatch": mode[KERNEL_HEADER + MODE_SITE:KERNEL_HEADER + BRK_SITE + 4].hex(),
        "limitation": "iBEC printer visibility depends on recovery UART configuration; kernel trap is terminal before opcode-6 send.",
    }
    if not create and json.loads(RECORD.read_text()) != record:
        raise RuntimeError("preflight record or assembly changed")
    carrier.preflight()
    if create:
        RECORD.write_text(json.dumps(record, indent=2) + "\n")


def boot() -> None:
    if not SERIALIS.is_file():
        raise RuntimeError("pinned Serialis capture file missing")
    captures = SERIALIS.parents[1].glob("*/capture.raw")
    if max(captures, key=lambda p: p.stat().st_mtime).resolve() != SERIALIS.resolve():
        raise RuntimeError("Serialis session changed; update pinned path")
    start = SERIALIS.stat().st_size
    marker = WORK / "boot.start.json"
    if marker.exists():
        raise RuntimeError("boot marker already exists")
    marker.write_text(json.dumps({"serialisPath": str(SERIALIS), "serialisOffset": start}, indent=2) + "\n")
    host_log = WORK / "boot.host.log"
    with host_log.open("x") as out, contextlib.redirect_stdout(out):
        carrier.boot_saved()
    print(json.dumps({"serialisOffset": start, "serialisPath": str(SERIALIS),
                      "hostLog": str(host_log)}), flush=True)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=("preflight", "verify", "boot"))
    args = parser.parse_args()
    if args.action == "preflight":
        configure(True)
        print("exact-build SEPFW descriptor/mode host preflight passed", flush=True)
    elif args.action == "verify":
        configure(False)
        print("preflighted SEPFW descriptor/mode artifacts verified", flush=True)
    else:
        configure(False)
        boot()


if __name__ == "__main__":
    main()
