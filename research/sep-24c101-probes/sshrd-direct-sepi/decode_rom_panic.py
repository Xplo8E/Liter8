#!/usr/bin/env python3
"""Decode the exact T8030 SEP ROM panic shape without printing its raw blob.

The per-SoC key and counter construction are public in
https://github.com/Cryptiiiic/SEPROMPanicDecrypt/blob/main/main.py.
OpenSSL encrypts the counter blocks in ECB mode here; one-block CBC with a
zero IV, as used by that tool, produces the same keystream for each block.
"""

from __future__ import annotations

import argparse
import hashlib
import re
import subprocess
from pathlib import Path


T8030_KEY = "8d12eb734a8550ad37b68b260ef74211217bddc0a5b09fae09bd26b7b1cfcf68"
ROM_BASE = 0x240000000
PANIC_RE = re.compile(rb"SEP ROM boot panic\. 0x([0-9a-fA-F]+)")


def decode(log: bytes) -> tuple[int, tuple[int, ...]]:
    matches = PANIC_RE.findall(log)
    if len(matches) != 1:
        raise ValueError("expected exactly one SEP ROM boot panic")
    packed = bytes.fromhex(matches[0].decode("ascii"))
    if len(packed) != 392:
        raise ValueError("unexpected T8030 ROM panic length")
    seed, ciphertext = packed[:8], packed[8:]
    counters = b"".join(
        index.to_bytes(8, "little") + seed
        for index in range(len(ciphertext) // 16)
    )
    result = subprocess.run(
        ["openssl", "enc", "-aes-256-ecb", "-nopad", "-nosalt", "-K", T8030_KEY],
        input=counters,
        capture_output=True,
        check=True,
    )
    if len(result.stdout) != len(ciphertext):
        raise ValueError("OpenSSL returned the wrong keystream length")
    plaintext = bytes(left ^ right for left, right in zip(ciphertext, result.stdout))
    words = tuple(int.from_bytes(plaintext[index:index + 8], "little")
                  for index in range(0, len(plaintext), 8))
    if (len(words) != 48 or words[0] != 0xff or words[1] > 0xffff
            or any(not ROM_BASE <= word < ROM_BASE + 0x20000 for word in words[2:8])
            or any(words[8:])):
        raise ValueError("unexpected decoded ROM panic shape; decoded bytes withheld")
    # A second XOR must reproduce every ciphertext byte. This catches a
    # truncated or malformed counter stream before returning any decoded word.
    if bytes(left ^ right for left, right in zip(plaintext, result.stdout)) != ciphertext:
        raise ValueError("ROM panic keystream round trip failed")
    return words[1], tuple(word - ROM_BASE for word in words[2:8])


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("serial_segment", type=Path)
    parser.add_argument("--expect-sha256", help="guard the exact private input segment")
    args = parser.parse_args()
    log = args.serial_segment.read_bytes()
    if args.expect_sha256 and hashlib.sha256(log).hexdigest() != args.expect_sha256:
        parser.error("serial segment SHA-256 mismatch")
    status, frames = decode(log)
    print(f"T8030 SEP ROM panic status: {status:#x}")
    print("ROM return offsets: " + ", ".join(f"{offset:#x}" for offset in frames))


if __name__ == "__main__":
    main()
