#!/usr/bin/env python3
"""Exact-24C101 host-only A22/A23 manager mailbox receive diagnostic.

The original authenticated processor read remains unchanged.  The diagnostic
reuses the optional kdebug trace block after that read to emit one Serialis
line for every read result, then resumes the original success/error routing.
"""

from __future__ import annotations

import hashlib
import json
import struct
from pathlib import Path


HERE = Path(__file__).resolve().parent
SOURCE = HERE.parent / "mailbox-routing-24C101-candidate" / "kernelcache.boot-sep-endpoint-poll-mailbox-routing-traps.24C101.raw"
OUTPUT = HERE / "kernelcache.A22-A23.manager-rx-serial.24C101.raw"
MANIFEST = HERE / "manager-rx-serial.24C101.json"
SOURCE_SHA256 = "d34678442446821eb1a539a02c7b696929a3886a2007698136603c408bab690d"
BASE = 0xFFFFFFF007004000
GAP_START = 0x18D182
GAP_END = 0x18D1C0
FORMAT = b"L8 SEP RX rc=0x%08x out=0x%016llx\n\0"
LOGGER = 0x21C52A0

# Original words in the device-tested A22/A23 raw image.  In particular the
# authenticated BLRAA at 0x21a1bf0 is deliberately absent from this table.
PREIMAGE = {
    0x21A1BFC: 0x35001080,  # CBNZ W0, original error cleanup
    0x21A1C20: 0xB9400309,  # optional kdebug block begins
    0x21A1C24: 0x721C793F,
    0x21A1C28: 0x54000180,
    0x21A1C2C: 0xD360FD02,
    0x21A1C30: 0x2A0803E1,
    0x21A1C34: 0x52800400,
    0x21A1C38: 0x72B04120,
    0x21A1C3C: 0xD2800003,
    0x21A1C40: 0xD2800004,
    0x21A1C44: 0xD2800005,
    0x21A1C48: 0x94008F9A,
    0x21A1E08: 0x34FFF0C0,  # loop read: CBZ W0, trace/success
}


def sign_extend(value: int, bits: int) -> int:
    return value - (1 << bits) if value & (1 << (bits - 1)) else value


def branch(pc: int, target: int, link: bool = False) -> int:
    delta = target - pc
    assert delta % 4 == 0 and -(1 << 27) <= delta < (1 << 27)
    return (0x94000000 if link else 0x14000000) | ((delta // 4) & 0x3FFFFFF)


def cbnz_w0(pc: int, target: int) -> int:
    delta = target - pc
    assert delta % 4 == 0 and -(1 << 20) <= delta < (1 << 20)
    return 0x35000000 | (((delta // 4) & 0x7FFFF) << 5)


def adrp_x0(pc: int, target: int) -> int:
    pages = (target >> 12) - (pc >> 12)
    assert -(1 << 20) <= pages < (1 << 20)
    imm = pages & 0x1FFFFF
    return 0x90000000 | ((imm & 3) << 29) | (((imm >> 2) & 0x7FFFF) << 5)


def add_x0_immediate(value: int) -> int:
    assert 0 <= value < 4096
    return 0x91000000 | (value << 10)


def check_gap_section(data: bytes) -> None:
    """Prove the format resides in mapped zero alignment, not another string."""
    head = 0x167040
    assert data[head : head + 4] == b"\xcf\xfa\xed\xfe"
    ncmds = struct.unpack_from("<I", data, head + 16)[0]
    p = head + 32
    found = False
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", data, p)
        assert cmdsize >= 8
        if cmd == 0x19:
            name = data[p + 8 : p + 24].rstrip(b"\0")
            vmaddr, vmsize, fileoff, filesize, _, _, nsects, _ = struct.unpack_from("<QQQQIIII", data, p + 24)
            if name == b"__TEXT" and fileoff <= GAP_START and GAP_END <= fileoff + filesize:
                assert vmaddr + GAP_START - fileoff == BASE + GAP_START
                assert GAP_END - fileoff <= vmsize
                sections = {}
                q = p + 72
                for _ in range(nsects):
                    sect = bytes(data[q : q + 16]).rstrip(b"\0")
                    _, size, offset = struct.unpack_from("<QQI", data, q + 32)
                    sections[sect] = (offset, size)
                    q += 80
                assert sections[b"__cstring"][0] + sections[b"__cstring"][1] == GAP_START
                assert sections[b"__const"][0] == GAP_END
                found = True
        p += cmdsize
    assert found
    assert data[GAP_START:GAP_END] == bytes(GAP_END - GAP_START)
    assert len(FORMAT) <= GAP_END - GAP_START


def make_patch() -> dict[int, int]:
    # [SP] and [SP+8] are Apple arm64 stack varargs.  X8 is the output slot
    # read immediately after BLRAA, copied to [SP+0x28] by unmodified code.
    return {
        0x21A1BFC: cbnz_w0(0x21A1BFC, 0x21A1C20),
        0x21A1C20: 0xF90003E0,  # STR X0,[SP]
        0x21A1C24: 0xF90007E8,  # STR X8,[SP,#8]
        0x21A1C28: adrp_x0(BASE + 0x21A1C28, BASE + GAP_START),
        0x21A1C2C: add_x0_immediate(GAP_START & 0xFFF),
        0x21A1C30: branch(0x21A1C30, LOGGER, link=True),
        0x21A1C34: 0xB94003E0,  # LDR W0,[SP]
        0x21A1C38: cbnz_w0(0x21A1C38, 0x21A1E0C),
        0x21A1C3C: 0xD503201F,  # NOP, no branch targets into this range
        0x21A1C40: 0xD503201F,
        0x21A1C44: 0xD503201F,
        0x21A1C48: 0xD503201F,
        0x21A1E08: branch(0x21A1E08, 0x21A1C20),
    }


def main() -> None:
    if not __debug__:
        raise SystemExit("Python -O disables exact-byte preflight; refusing to build")
    if OUTPUT.exists() or MANIFEST.exists():
        raise SystemExit("Output already exists; refusing to overwrite private evidence")
    data = bytearray(SOURCE.read_bytes())
    source_hash = hashlib.sha256(data).hexdigest()
    assert source_hash == SOURCE_SHA256, source_hash
    check_gap_section(data)
    assert struct.unpack_from("<I", data, 0x21A1BF0)[0] == 0xD73F0931  # BLRAA X9,X17
    assert struct.unpack_from("<I", data, 0x21A1C4C)[0] == 0x3940A3E8  # original dispatch reload
    assert struct.unpack_from("<I", data, 0x21A1C50)[0] == 0x34000088  # CBZ EP0
    assert struct.unpack_from("<I", data, 0x21A1C54)[0] == 0x14000012  # non-EP0
    assert struct.unpack_from("<I", data, 0x21A1E0C)[0] == 0xF9454260  # cleanup
    patch = make_patch()
    assert set(patch) == set(PREIMAGE)
    for offset, expected in PREIMAGE.items():
        actual = struct.unpack_from("<I", data, offset)[0]
        assert actual == expected, f"preimage at {offset:#x}: {actual:#x} != {expected:#x}"
    for offset, word in patch.items():
        struct.pack_into("<I", data, offset, word)
    data[GAP_START : GAP_START + len(FORMAT)] = FORMAT
    for offset, word in patch.items():
        assert struct.unpack_from("<I", data, offset)[0] == word
    assert struct.unpack_from("<I", data, 0x21A1BF0)[0] == 0xD73F0931
    assert data[GAP_START + len(FORMAT) : GAP_END] == bytes(GAP_END - GAP_START - len(FORMAT))
    output_hash = hashlib.sha256(data).hexdigest()
    manifest = {
        "build": "24C101",
        "board": "n104ap",
        "source": str(SOURCE),
        "source_sha256": source_hash,
        "output_sha256": output_hash,
        "output_size": len(data),
        "format_offset": f"0x{GAP_START:x}",
        "format_bytes_hex": FORMAT.hex(),
        "logger_raw_offset": f"0x{LOGGER:x}",
        "patch_words": [
            {"raw_offset": f"0x{offset:x}", "before": f"0x{PREIMAGE[offset]:08x}", "after": f"0x{patch[offset]:08x}"}
            for offset in sorted(patch)
        ],
        "cave": "none; 62-byte mapped zero section-alignment gap for format only",
        "device_test": "not run",
    }
    OUTPUT.write_bytes(data)
    MANIFEST.write_text(json.dumps(manifest, indent=2) + "\n")
    print(f"{OUTPUT}: {len(data)} bytes SHA256 {output_hash}")
    print(f"{MANIFEST}")


if __name__ == "__main__":
    main()
