#!/usr/bin/env python3
"""Build an exact-24C101, terminal ten-second SEP outbox/lock snapshot.

This is a private diagnostic, not a resolver or production patch.  Its one
hook is reachable only from AppleSEPManager's manager+0x100 timer callback.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import struct
from pathlib import Path


HERE = Path(__file__).resolve().parent
SOURCE = (
    HERE.parent.parent.parent
    / "mailbox-routing-24C101-candidate"
    / "kernelcache.boot-sep-endpoint-poll-mailbox-routing-traps.24C101.raw"
)
OUTPUT = HERE / "kernelcache.A25v2-timer-guard-reasons.24C101.raw"
RECORD = HERE / "record.json"
SOURCE_SHA256 = "d34678442446821eb1a539a02c7b696929a3886a2007698136603c408bab690d"
CAVE_PREIMAGE_SHA256 = "639797db5b44f98e7a3a3c57aa862f04f12596982b95755c5c33d7bbb06ed436"
KERNEL_BASE = 0xFFFFFFF007004000
CAVE = 0xFFFFFFF0091A5A68
TIMER_HOOK = 0xFFFFFFF0091A5B24
VTABLE_1 = 0xFFFFFFF007CD9D20
VTABLE_2 = 0xFFFFFFF007CDA500
assert VTABLE_2 - VTABLE_1 == 0x7E0


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(8 * 1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def word(value: int) -> bytes:
    return struct.pack("<I", value)


def branch(site: int, target: int) -> bytes:
    delta = target - site
    assert delta % 4 == 0 and -(1 << 27) <= delta < (1 << 27)
    return word(0x14000000 | ((delta // 4) & 0x3FFFFFF))


def branch_ne(site: int, target: int) -> bytes:
    delta = target - site
    assert delta % 4 == 0 and -(1 << 20) <= delta < (1 << 20)
    return word(0x54000001 | (((delta // 4) & 0x7FFFF) << 5))


def cbz_x(site: int, target: int, register: int) -> bytes:
    delta = target - site
    assert delta % 4 == 0 and -(1 << 20) <= delta < (1 << 20)
    assert 0 <= register <= 30
    return word(0xB4000000 | (((delta // 4) & 0x7FFFF) << 5) | register)


def adrp(site: int, target: int, register: int) -> bytes:
    pages = ((target & ~0xFFF) - (site & ~0xFFF)) // 0x1000
    assert -(1 << 20) <= pages < (1 << 20)
    encoded = pages & 0x1FFFFF
    return word(0x90000000 | ((encoded & 3) << 29) | (((encoded >> 2) & 0x7FFFF) << 5) | register)


def at(offset: int, code: bytes, note: str) -> None:
    assert len(code) == 4 and offset == len(CAVE_WORDS) * 4
    CAVE_WORDS.append(code)
    NOTES.append((offset, note))


# X19 is the manager, saved by the stock timer callback.  The diagnostic
# always traps if this callback reaches its hook; it need not preserve its
# original MOV X0,X19 because BRK never returns.  The callback's existing
# PAC-authenticated return and sepPanicCheck tail remain in the input image.
CAVE_WORDS: list[bytes] = []
NOTES: list[tuple[int, str]] = []
TRAP = CAVE + 0x78
LOCK = CAVE + 0x50
at(0x00, bytes.fromhex("63de40b9"), "ldr w3, [x19, #0xdc]: manager state")
at(0x04, bytes.fromhex("64ca40b9"), "ldr w4, [x19, #0xc8]: actual power")
at(0x08, bytes.fromhex("21008052"), "mov w1, #1: null processor reason")
at(0x0C, bytes.fromhex("02008012"), "mov w2, #-1: Booter status unavailable")
at(0x10, bytes.fromhex("667640f9"), "ldr x6, [x19, #0xe8]: Booter")
at(0x14, cbz_x(CAVE + 0x14, CAVE + 0x1C, 6), "skip status if Booter null")
at(0x18, bytes.fromhex("c2644179"), "ldrh w2, [x6, #0xb2]: Booter status")
at(0x1C, bytes.fromhex("654640f9"), "ldr x5, [x19, #0x88]: processor")
at(0x20, cbz_x(CAVE + 0x20, TRAP, 5), "null processor: trap with reason 1")
at(0x24, bytes.fromhex("41008052"), "mov w1, #2: non-V4 vtable reason")
at(0x28, bytes.fromhex("b00040f9"), "ldr x16, [x5]: signed vtable")
at(0x2C, bytes.fromhex("f10305aa"), "mov x17, x5: auth discriminator seed")
at(0x30, bytes.fromhex("31b4f9f2"), "movk x17, #0xcda1, lsl #48")
at(0x34, bytes.fromhex("301ac1da"), "autda x16, x17: authenticate vtable")
at(0x38, adrp(CAVE + 0x38, VTABLE_1, 9), "adrp x9, first exact V4 vtable")
at(0x3C, bytes.fromhex("29813491"), "add x9, x9, #0xd20")
at(0x40, bytes.fromhex("090209cb"), "sub x9, x16, x9: vtable delta")
at(0x44, cbz_x(CAVE + 0x44, LOCK, 9), "first V4 table: check lock")
at(0x48, bytes.fromhex("3f811ff1"), "cmp x9, #0x7e0: second V4 table")
at(0x4C, branch_ne(CAVE + 0x4C, TRAP), "other class: trap reason 2")
at(0x50, bytes.fromhex("61008052"), "mov w1, #3: null lock pointer reason")
at(0x54, bytes.fromhex("a77040f9"), "ldr x7, [x5, #0xe0]: V4 lock pointer")
at(0x58, cbz_x(CAVE + 0x58, TRAP, 7), "null lock pointer: trap reason 3")
at(0x5C, bytes.fromhex("e70040f9"), "ldr x7, [x7]: raw lock word")
at(0x60, bytes.fromhex("81008052"), "mov w1, #4: null MMIO map reason")
at(0x64, bytes.fromhex("a88040f9"), "ldr x8, [x5, #0x100]: V4 map")
at(0x68, cbz_x(CAVE + 0x68, TRAP, 8), "null map: trap reason 4")
at(0x6C, bytes.fromhex("08214091"), "add x8, x8, #8, lsl #12")
at(0x70, bytes.fromhex("000d41b9"), "ldr w0, [x8, #0x10c]: OUTBOX_CTRL")
at(0x74, bytes.fromhex("01008052"), "mov w1, #0: valid MMIO snapshot")
at(0x78, bytes.fromhex("c04421d4"), "brk #0xa26: unconditional timer report")
CAVE_BYTES = b"".join(CAVE_WORDS)
assert len(CAVE_BYTES) == 124 and CAVE + len(CAVE_BYTES) == 0xFFFFFFF0091A5AE4


def main() -> None:
    actual_hash = sha256(SOURCE)
    if actual_hash != SOURCE_SHA256:
        raise SystemExit(f"source SHA-256 mismatch: {actual_hash}")
    if OUTPUT.exists() or RECORD.exists():
        raise SystemExit("output already exists; preserving it")
    hook_offset = TIMER_HOOK - KERNEL_BASE
    cave_offset = CAVE - KERNEL_BASE
    with SOURCE.open("rb") as f:
        f.seek(hook_offset)
        hook_before = f.read(4)
        f.seek(cave_offset)
        cave_before = f.read(len(CAVE_BYTES))
    if hook_before != bytes.fromhex("e00313aa"):
        raise SystemExit("timer hook preimage mismatch")
    if hashlib.sha256(cave_before).hexdigest() != CAVE_PREIMAGE_SHA256:
        raise SystemExit("dead-body cave preimage mismatch")
    hook_after = branch(TIMER_HOOK, CAVE)

    with SOURCE.open("rb") as source, OUTPUT.open("xb") as output:
        shutil.copyfileobj(source, output, 8 * 1024 * 1024)
    with OUTPUT.open("r+b") as f:
        f.seek(hook_offset)
        f.write(hook_after)
        f.seek(cave_offset)
        f.write(CAVE_BYTES)

    record = {
        "source": str(SOURCE), "sourceSHA256": actual_hash,
        "output": str(OUTPUT), "outputSHA256": sha256(OUTPUT),
        "site": "AppleSEPManager manager+0x100 timer, 10-second callback",
        "trap": "BRK #0x0a26 at cave+0x78",
        "trapRegisters": {
            "W0": "OUTBOX_CTRL only if W1=0; otherwise stale/ignore",
            "W1": "0=valid, 1=null processor, 2=non-V4, 3=null lock pointer, 4=null MMIO map",
            "W2": "Booter status halfword or 0xffffffff if Booter null",
            "W3": "manager state", "W4": "actual power state",
            "X5": "processor pointer", "X7": "raw V4 lock word if W1=0 or 4",
        },
        "patches": [
            {"va": f"{TIMER_HOOK:#x}", "rawOffset": f"{hook_offset:#x}", "before": hook_before.hex(), "after": hook_after.hex()},
            {"va": f"{CAVE:#x}", "rawOffset": f"{cave_offset:#x}", "before": cave_before.hex(), "after": CAVE_BYTES.hex()},
        ],
        "caveNotes": [{"offset": f"{o:#x}", "instruction": note} for o, note in NOTES],
    }
    RECORD.write_text(json.dumps(record, indent=2) + "\n")
    print(json.dumps({"output": str(OUTPUT), "sha256": record["outputSHA256"], "patches": 2}))


if __name__ == "__main__":
    main()
