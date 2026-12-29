#!/usr/bin/env python3
"""Exact 24C101 one-site diagnostic: retain flag-1 kernel ROM response with DT flag 0.

Host only. The resulting kernel is a research probe, not a native SEP fix.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import subprocess
from pathlib import Path


ROOT = Path(__file__).resolve().parents[3]
HOST = ROOT / ".ios2731/sep-research/normal-ram-sepi-24C101/host-preflight"
DIR = HOST / "flag1-response"
SOURCE_IM4P = HOST / "clean-kernel/Kernelcache.im4p"
SOURCE_IM4P_SHA = "02a40b0e738e0cc0aba89b18b7866047805d87e9ae19b6110c700a95e8bd612b"
SOURCE_RAW = DIR / "Kernelcache.clean.raw"
SOURCE_RAW_SHA = "c6fe5d7b540b482106a97ead9b50d68c4bc4296d2c69afdea2fbccc7cde9d8eb"
PATCHED_RAW = DIR / "Kernelcache.flag1-response.raw"
PATCHED_IM4P = DIR / "Kernelcache.flag1-response.im4p"
ROUNDTRIP = DIR / "Kernelcache.flag1-response.roundtrip.raw"
SITE = 0x219E43C
PREIMAGE = bytes.fromhex("b6100034")  # CBZ W22, flag-0 response
REPLACEMENT = bytes.fromhex("1f2003d5")  # NOP, gated by opcode-0x0e dispatcher
LITER8 = ROOT / ".build/release/liter8"


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(*args: Path | str) -> None:
    result = subprocess.run([str(arg) for arg in args], capture_output=True,
                            timeout=180)
    if result.returncode:
        raise RuntimeError(f"{Path(str(args[0])).name} failed with status {result.returncode}")


def check() -> None:
    if sha(SOURCE_IM4P) != SOURCE_IM4P_SHA or sha(SOURCE_RAW) != SOURCE_RAW_SHA:
        raise RuntimeError("exact clean endpoint-poll input changed")
    before, after = SOURCE_RAW.read_bytes(), PATCHED_RAW.read_bytes()
    if (before[SITE:SITE + 4] != PREIMAGE
            or len(before) != len(after)
            or after != before[:SITE] + REPLACEMENT + before[SITE + 4:]):
        raise RuntimeError("flag-1 response raw differs beyond the guarded instruction")
    if PATCHED_IM4P.read_bytes()[13:17] != SOURCE_IM4P.read_bytes()[13:17]:
        raise RuntimeError("repacked kernel IM4P type changed")
    if ROUNDTRIP.read_bytes() != after:
        raise RuntimeError("repacked kernel failed raw round trip")
    print(f"host: single CBZ-to-NOP kernel probe verified; IM4P SHA-256 {sha(PATCHED_IM4P)}")


def prepare() -> None:
    DIR.mkdir(parents=True, exist_ok=True)
    os.environ["TMPDIR"] = str(DIR)
    if sha(SOURCE_IM4P) != SOURCE_IM4P_SHA:
        raise RuntimeError("clean endpoint-poll IM4P changed")
    if not SOURCE_RAW.exists():
        run(LITER8, "im4p", "extract", SOURCE_IM4P, SOURCE_RAW)
    if sha(SOURCE_RAW) != SOURCE_RAW_SHA:
        raise RuntimeError("clean endpoint-poll raw changed")
    original = SOURCE_RAW.read_bytes()
    if original[SITE:SITE + 4] != PREIMAGE:
        raise RuntimeError("flag-1 response site preimage mismatch")
    patched = original[:SITE] + REPLACEMENT + original[SITE + 4:]
    if PATCHED_RAW.exists():
        if PATCHED_RAW.read_bytes() != patched:
            raise RuntimeError("existing patched kernel differs")
    else:
        PATCHED_RAW.write_bytes(patched)
    if not PATCHED_IM4P.exists():
        run(LITER8, "im4p", "repack", SOURCE_IM4P, PATCHED_RAW, PATCHED_IM4P)
    if not ROUNDTRIP.exists():
        run(LITER8, "im4p", "extract", PATCHED_IM4P, ROUNDTRIP)
    check()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prepare", action="store_true")
    args = parser.parse_args()
    if args.prepare:
        prepare()
    else:
        check()
