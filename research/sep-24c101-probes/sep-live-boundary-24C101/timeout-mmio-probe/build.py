#!/usr/bin/env python3
"""Build the guarded 24C101 A25 ten-second V4 OUTBOX_CTRL trap."""

from __future__ import annotations

import hashlib
import json
import shutil
import struct
from pathlib import Path


HERE = Path(__file__).resolve().parent
SOURCE = (
    HERE.parent.parent
    / "mailbox-routing-24C101-candidate"
    / "kernelcache.boot-sep-endpoint-poll-mailbox-routing-traps.24C101.raw"
)
OUTPUT = HERE / "kernelcache.A25-timeout-v4-outbox.24C101.raw"
RECORD = HERE / "record.json"
EXPECTED_SHA256 = "d34678442446821eb1a539a02c7b696929a3886a2007698136603c408bab690d"
KERNEL_BASE = 0xFFFFFFF007004000
CAVE = 0xFFFFFFF0091A5A68
TIMER_HOOK = 0xFFFFFFF0091A5B24
RESUME = TIMER_HOOK + 4
VTABLE_1 = 0xFFFFFFF007CD9D20
VTABLE_2 = 0xFFFFFFF007CDA500
assert VTABLE_2 - VTABLE_1 == 0x7E0


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(8 * 1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def u32(value: int) -> bytes:
    return struct.pack("<I", value)


def b(source: int, target: int) -> bytes:
    delta = target - source
    assert delta % 4 == 0 and -(1 << 27) <= delta < (1 << 27)
    return u32(0x14000000 | ((delta // 4) & 0x3FFFFFF))


def b_cond(source: int, target: int, condition: int) -> bytes:
    delta = target - source
    assert delta % 4 == 0 and -(1 << 20) <= delta < (1 << 20)
    return u32(0x54000000 | (((delta // 4) & 0x7FFFF) << 5) | condition)


def cbz(source: int, target: int, register: int) -> bytes:
    delta = target - source
    assert delta % 4 == 0 and -(1 << 20) <= delta < (1 << 20)
    return u32(0xB4000000 | (((delta // 4) & 0x7FFFF) << 5) | register)


def adrp(source: int, target: int, register: int) -> bytes:
    pages = ((target & ~0xFFF) - (source & ~0xFFF)) // 0x1000
    assert -(1 << 20) <= pages < (1 << 20)
    encoded = pages & 0x1FFFFF
    return u32(0x90000000 | ((encoded & 3) << 29) | (((encoded >> 2) & 0x7FFFF) << 5) | register)


def at(offset: int, code: bytes) -> bytes:
    assert len(code) == 4
    assert len(cave_words) * 4 == offset
    cave_words.append(code)
    return code


# The hook executes in AppleSEPManager's +0x100 timer callback immediately
# after its 10,000 ms rearm, with X19=manager. Guards fail open to stock flow.
cave_words: list[bytes] = []
RESTORE = CAVE + 0x74
MMIO = CAVE + 0x60
at(0x00, bytes.fromhex("61de40b9"))  # ldr w1, [x19, #0xdc]  manager state
at(0x04, bytes.fromhex("3f140071"))  # cmp w1, #5
at(0x08, b_cond(CAVE + 0x08, RESTORE, 1))  # b.ne restore
at(0x0C, bytes.fromhex("65ca40b9"))  # ldr w5, [x19, #0xc8]  actual power
at(0x10, bytes.fromhex("bf080071"))  # cmp w5, #2
at(0x14, b_cond(CAVE + 0x14, RESTORE, 1))
at(0x18, bytes.fromhex("634640f9"))  # ldr x3, [x19, #0x88]  processor
at(0x1C, cbz(CAVE + 0x1C, RESTORE, 3))
at(0x20, bytes.fromhex("667640f9"))  # ldr x6, [x19, #0xe8]  Booter
at(0x24, cbz(CAVE + 0x24, RESTORE, 6))
at(0x28, bytes.fromhex("c2644179"))  # ldrh w2, [x6, #0xb2]
at(0x2C, bytes.fromhex("5f940171"))  # cmp w2, #0x65  IMG4 ACK state
at(0x30, b_cond(CAVE + 0x30, RESTORE, 1))
at(0x34, bytes.fromhex("700040f9"))  # ldr x16, [x3]  signed vtable
at(0x38, bytes.fromhex("f10303aa"))  # mov x17, x3
at(0x3C, bytes.fromhex("31b4f9f2"))  # movk x17, #0xcda1, lsl #48
at(0x40, bytes.fromhex("301ac1da"))  # autda x16, x17
at(0x44, adrp(CAVE + 0x44, VTABLE_1, 9))
at(0x48, bytes.fromhex("29813491"))  # add x9, x9, #0xd20
at(0x4C, bytes.fromhex("1f0209eb"))  # cmp x16, x9
at(0x50, b_cond(CAVE + 0x50, MMIO, 0))  # b.eq mmio
at(0x54, bytes.fromhex("29811f91"))  # add x9, x9, #0x7e0  V4 table 2
at(0x58, bytes.fromhex("1f0209eb"))  # cmp x16, x9
at(0x5C, b_cond(CAVE + 0x5C, RESTORE, 1))
at(0x60, bytes.fromhex("688040f9"))  # ldr x8, [x3, #0x100]  V4 map
at(0x64, cbz(CAVE + 0x64, RESTORE, 8))
at(0x68, bytes.fromhex("08214091"))  # add x8, x8, #8, lsl #12
at(0x6C, bytes.fromhex("000d41b9"))  # ldr w0, [x8, #0x10c] = map+0x810c
at(0x70, bytes.fromhex("a04421d4"))  # brk #0xa25
at(0x74, bytes.fromhex("e00313aa"))  # replay: mov x0, x19
at(0x78, b(CAVE + 0x78, RESUME))
CAVE_BYTES = b"".join(cave_words)
assert len(CAVE_BYTES) == 124 and CAVE + len(CAVE_BYTES) == 0xFFFFFFF0091A5AE4


def main() -> None:
    actual_hash = sha256(SOURCE)
    if actual_hash != EXPECTED_SHA256:
        raise SystemExit(f"source SHA-256 mismatch: {actual_hash}")
    if OUTPUT.exists() or RECORD.exists():
        raise SystemExit("output already exists; preserving it")
    patches = (
        (TIMER_HOOK, bytes.fromhex("e00313aa"), b(TIMER_HOOK, CAVE), "10s timer hook"),
        (CAVE, None, CAVE_BYTES, "unreachable didTimeout body"),
    )
    records = []
    with SOURCE.open("rb") as source:
        for address, expected, replacement, reason in patches:
            offset = address - KERNEL_BASE
            source.seek(offset)
            original = source.read(len(replacement))
            if len(original) != len(replacement) or (expected is not None and original != expected):
                raise SystemExit(f"preimage mismatch at {address:#x}")
            records.append({"va": f"{address:#x}", "rawOffset": f"{offset:#x}", "reason": reason, "before": original.hex(), "after": replacement.hex()})

    with SOURCE.open("rb") as source, OUTPUT.open("xb") as output:
        shutil.copyfileobj(source, output, 8 * 1024 * 1024)
    with OUTPUT.open("r+b") as output:
        for address, _, replacement, _ in patches:
            output.seek(address - KERNEL_BASE)
            output.write(replacement)
    payload = {
        "source": str(SOURCE), "sourceSHA256": actual_hash,
        "output": str(OUTPUT), "outputSHA256": sha256(OUTPUT),
        "trap": "BRK #0x0a25",
        "trapRegisters": {"W0": "V4 OUTBOX_CTRL at MMIO 0x810c", "W1": "manager state", "W2": "Booter status halfword", "X3": "processor pointer"},
        "patches": records,
    }
    RECORD.write_text(json.dumps(payload, indent=2) + "\n")
    print(json.dumps({"output": str(OUTPUT), "sha256": payload["outputSHA256"], "patches": len(records)}))


if __name__ == "__main__":
    main()
