#!/usr/bin/env python3
"""Read-only reproduction of the fork AKS cave's zero-run eligibility check."""

import struct
import sys
from pathlib import Path

if len(sys.argv) != 2:
    raise SystemExit("usage: cave_probe.py <clean raw kernelcache>")

data = Path(sys.argv[1]).read_bytes()


def u32(offset):
    return struct.unpack_from("<I", data, offset)[0]


def u64(offset):
    return struct.unpack_from("<Q", data, offset)[0]


def commands(header):
    offset = header + 32
    for _ in range(u32(header + 16)):
        kind, size = u32(offset), u32(offset + 4)
        if size < 8 or offset + size > len(data):
            raise ValueError(f"bad load command at {offset:#x}")
        yield offset, kind, size
        offset += size


if u32(0) != 0xFEEDFACF:
    raise ValueError("expected little-endian 64-bit Mach-O")

kernel = None
for offset, kind, size in commands(0):
    if kind != 0x80000035:  # LC_FILESET_ENTRY
        continue
    name_offset = u32(offset + 24)
    if name_offset >= size:
        continue
    name = data[offset + name_offset : offset + size].split(b"\0", 1)[0]
    if name == b"com.apple.kernel":
        kernel = u64(offset + 16)
        break

if kernel is None:
    raise ValueError("com.apple.kernel fileset entry is absent")

ranges = []
for offset, kind, _ in commands(kernel):
    if kind != 0x19:  # LC_SEGMENT_64
        continue
    name = data[offset + 8 : offset + 24].split(b"\0", 1)[0]
    file_offset, file_size, init_prot = u64(offset + 40), u64(offset + 48), u32(offset + 60)
    if name == b"__TEXT_EXEC" and init_prot & 4 and file_size:
        ranges.append((file_offset, file_offset + file_size))

print(f"kernel fileset offset: {kernel:#x}")
print("shim: 81 words; minimum zero run: 162 words")
for lo, hi in ranges:
    runs = []
    start = None
    for offset in range((lo + 3) & ~3, hi - 3, 4):
        if u32(offset) == 0:
            if start is None:
                start = offset
        elif start is not None:
            runs.append((start, offset, False))
            start = None
    if start is not None:
        runs.append((start, hi, True))
    eligible = [
        (a, b) for a, b, trailing in runs
        if not trailing and a > lo and (b - a) // 4 >= 162
    ]
    interior_words = [(b - a) // 4 for a, b, trailing in runs if not trailing]
    print(f"kernel __TEXT_EXEC: {lo:#x}..{hi:#x}")
    print(f"zero runs: {len(runs)}")
    print(f"largest interior run: {max(interior_words, default=0)} words")
    print(f"eligible runs: {len(eligible)}")
    for a, b in eligible:
        print(f"eligible: {a:#x}..{b:#x} ({(b - a) // 4} words)")
