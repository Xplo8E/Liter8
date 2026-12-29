#!/usr/bin/env python3
"""Make the exact 24C101 A22/A23 post-ACK receive trap kernel.

This is a terminal diagnostic artifact. It preserves the A22/A23 plan and
changes only two manager instructions plus a stubbed didTimeout body.
"""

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
OUTPUT = HERE / "kernelcache.post-ack-manager-first-read.24C101.raw"
RECORD = HERE / "record.json"
EXPECTED_SHA256 = "d34678442446821eb1a539a02c7b696929a3886a2007698136603c408bab690d"
KERNEL_BASE = 0xFFFFFFF007004000
CAVE = 0xFFFFFFF0091A5A68
ENTRY_HOOK = 0xFFFFFFF0091A5B70
READ_HOOK = 0xFFFFFFF0091A5BF4


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(8 * 1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def word(value: int) -> bytes:
    return struct.pack("<I", value)


def branch(source: int, target: int) -> bytes:
    displacement = target - source
    assert displacement % 4 == 0 and -(1 << 27) <= displacement < (1 << 27)
    return word(0x14000000 | ((displacement // 4) & 0x3FFFFFF))


def cbz(source: int, target: int, register: int, wide: bool) -> bytes:
    displacement = target - source
    assert displacement % 4 == 0 and -(1 << 20) <= displacement < (1 << 20)
    return word((0xB4000000 if wide else 0x34000000) | (((displacement // 4) & 0x7FFFF) << 5) | register)


# First check runs once per manager callback invocation. The first invocation
# can accept 0x6a during its receive loop, but its flag remains zero.
entry_cave = b"".join(
    (
        bytes.fromhex("09008052"),  # mov w9, #0
        bytes.fromhex("6a7640f9"),  # ldr x10, [x19, #0xe8]  Booter
        cbz(CAVE + 0x08, CAVE + 0x18, 10, True),
        bytes.fromhex("4a654179"),  # ldrh w10, [x10, #0xb2]
        bytes.fromhex("5f950171"),  # cmp w10, #0x65
        bytes.fromhex("e9179f1a"),  # cset w9, eq
        bytes.fromhex("e9230039"),  # strb w9, [sp, #8]
        bytes.fromhex("604640f9"),  # replay: ldr x0, [x19, #0x88]
        branch(CAVE + 0x20, ENTRY_HOOK + 4),
    )
)

# The first receive return is before the function overwrites its message word.
# W0 retains the provider return code. X1 holds the 64-bit output word, even
# when unsuccessful (then it may retain the 0xAA sentinel).
READ_CAVE = CAVE + len(entry_cave)
read_cave = b"".join(
    (
        bytes.fromhex("e9234039"),  # ldrb w9, [sp, #8]
        cbz(READ_CAVE + 0x04, READ_CAVE + 0x1C, 9, False),
        bytes.fromhex("e10b40f9"),  # ldr x1, [sp, #0x10]
        bytes.fromhex("e20313aa"),  # mov x2, x19  manager
        bytes.fromhex("637640f9"),  # ldr x3, [x19, #0xe8]
        bytes.fromhex("63644179"),  # ldrh w3, [x3, #0xb2]
        bytes.fromhex("804421d4"),  # brk #0xa24
        bytes.fromhex("e80b40f9"),  # replay: ldr x8, [sp, #0x10]
        branch(READ_CAVE + 0x20, READ_HOOK + 4),
    )
)
assert len(entry_cave) == 36 and len(read_cave) == 36
assert READ_CAVE == 0xFFFFFFF0091A5A8C
assert CAVE + len(entry_cave) + len(read_cave) == 0xFFFFFFF0091A5AB0

patches = (
    (ENTRY_HOOK, bytes.fromhex("004440f9"), branch(ENTRY_HOOK, CAVE), "entry guard hook"),
    (READ_HOOK, bytes.fromhex("e80b40f9"), branch(READ_HOOK, READ_CAVE), "first receive return hook"),
    (CAVE, None, entry_cave + read_cave, "unreachable didTimeout body"),
)


def main() -> None:
    actual_hash = sha256(SOURCE)
    if actual_hash != EXPECTED_SHA256:
        raise SystemExit(f"source SHA-256 mismatch: {actual_hash}")
    if OUTPUT.exists() or RECORD.exists():
        raise SystemExit("output already exists; preserving it")

    with SOURCE.open("rb") as stream:
        records = []
        for address, expected, replacement, reason in patches:
            offset = address - KERNEL_BASE
            stream.seek(offset)
            original = stream.read(len(replacement))
            if len(original) != len(replacement) or (expected is not None and original != expected):
                raise SystemExit(f"preimage mismatch at {address:#x}")
            records.append(
                {
                    "va": f"{address:#x}",
                    "rawOffset": f"{offset:#x}",
                    "reason": reason,
                    "before": original.hex(),
                    "after": replacement.hex(),
                }
            )

    with SOURCE.open("rb") as source, OUTPUT.open("xb") as output:
        shutil.copyfileobj(source, output, 8 * 1024 * 1024)
    with OUTPUT.open("r+b") as output:
        for address, _, replacement, _ in patches:
            output.seek(address - KERNEL_BASE)
            output.write(replacement)

    payload = {
        "source": str(SOURCE),
        "sourceSHA256": actual_hash,
        "output": str(OUTPUT),
        "outputSHA256": sha256(OUTPUT),
        "trap": "BRK #0x0a24",
        "trapRegisters": {"W0": "first receive return code", "X1": "first output word", "X2": "manager pointer", "W3": "Booter status halfword"},
        "patches": records,
    }
    RECORD.write_text(json.dumps(payload, indent=2) + "\n")
    print(json.dumps({"output": str(OUTPUT), "sha256": payload["outputSHA256"], "patches": len(records)}))


if __name__ == "__main__":
    main()
