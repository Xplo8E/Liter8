#!/usr/bin/env python3
"""Exercise both load-command shapes the launchd patcher can produce.

The second shape exists for iOS 18.7.12 (22H390), whose /sbin/launchd has 16
bytes of load-command slack where the 40-byte weak load for /usr/lib/lhook
needs 40: the patcher drops LC_FUNCTION_STARTS and LC_DATA_IN_CODE and rewrites
the block compactly. That is a boot-critical edit to PID 1's only executable, so
each property it relies on is asserted here on a synthetic Mach-O rather than
trusted:

  * the append shape is unchanged where the slack already exists
  * the reclaim shape drops exactly those two commands and nothing else
  * every kept command keeps its bytes, and every command stays 8-byte aligned
  * file size is unchanged, and the tail after the block is zero padding again
  * the rehash fixes page 0 and the byte-diff proof accepts the result
  * the byte-diff proof still rejects a single stray byte outside every
    permitted region on a freshly hashed image, and a stale page hash is
    reported as such

codesign is deliberately not used: a synthetic image has no requirements or CMS
blob to validate. The properties that matter for the device are the page hashes
(the same slots `codesign -v` walks) and the byte-diff, both checked here.

Set L18_LAUNCHD to the extracted 22H390 /sbin/launchd to repeat the whole chain
on the real binary; without it that section reports a skip.
"""
import hashlib
import importlib.util
import os
import pathlib
import struct
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
HOOK = ROOT / "device/launchdhook"
PATCHER = HOOK / "patch_launchd.py"
RESIGN = HOOK / "resign_pagehashes.py"
VERIFY = HOOK / "verify_diff.py"


def load(name):
    """Load a device tool as a module so its constants are the real ones."""
    spec = importlib.util.spec_from_file_location(name, HOOK / f"{name}.py")
    assert spec is not None and spec.loader is not None, f"cannot load {name}.py"
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


patch_launchd = load("patch_launchd")

PAGE = 4096
LC_SEGMENT_64 = 0x19
LC_FUNCTION_STARTS = 0x26
LC_DATA_IN_CODE = 0x29
LC_CODE_SIGNATURE = 0x1D
CSMAGIC_EMBEDDED_SIGNATURE = 0xFADE0CC0
CSMAGIC_CODEDIRECTORY = 0xFADE0C02


def segment(name, sections, fileoff, filesize):
    """One LC_SEGMENT_64, with (section name, file offset, size) tuples."""
    body = b""
    for section_name, offset, size in sections:
        body += struct.pack("<16s16sQQIIIIIIII", section_name.encode(),
                            b"__TEXT", 0x100000000 + offset, size, offset,
                            2, 0, 0, 0, 0, 0, 0)
    header = struct.pack("<II16sQQQQiiII", LC_SEGMENT_64, 72 + len(body),
                         name.encode(), 0, filesize, fileoff, filesize, 5, 5, len(sections), 0)
    return header + body


def signature_size(code_limit):
    """Bytes of embedded signature for this codeLimit: index plus one directory."""
    slots = (code_limit + PAGE - 1) // PAGE
    return 12 + 8 + 44 + 32 * slots


def superblob(code_limit, blob):
    """Build one embedded signature holding a single SHA-256 CodeDirectory."""
    slot_count = (code_limit + PAGE - 1) // PAGE
    header_size = 44
    hashes = b""
    for slot in range(slot_count):
        start = slot * PAGE
        hashes += hashlib.sha256(blob[start:min(start + PAGE, code_limit)]).digest()
    directory = struct.pack(">9I4BI", CSMAGIC_CODEDIRECTORY, header_size + len(hashes),
                            0x20400, 0, header_size, 0, 0, slot_count, code_limit,
                            32, 2, 0, 12, 0) + hashes
    index = struct.pack(">3I2I", CSMAGIC_EMBEDDED_SIGNATURE,
                        20 + len(directory), 1, 0, 20)
    return index + directory


def synthetic_macho(slack, metadata=True, text_size=PAGE * 2, path_length=14):
    """A minimal 64-bit Mach-O with a valid embedded signature.

    Its load-command block ends `slack` bytes before the first __TEXT section,
    which is the only property the patcher reads from the block layout. Every
    field is written before the page hashes are computed, so the stock image's
    signature is self-consistent and a stale slot means the patcher broke it.
    """
    command_sizes = [152, 72]                      # __TEXT (1 section), __LINKEDIT
    if metadata:
        command_sizes += [16, 16]                  # LC_FUNCTION_STARTS, LC_DATA_IN_CODE
    command_sizes += [16]                          # LC_CODE_SIGNATURE
    sizeofcmds = sum(command_sizes)
    ceiling = 32 + sizeofcmds + slack
    signature_offset = ((ceiling + text_size) + 15) & ~15
    blob_size = signature_size(signature_offset)

    commands = segment("__TEXT", [("__text", ceiling, text_size)], 0, ceiling + text_size)
    commands += segment("__LINKEDIT", [], signature_offset, blob_size)
    if metadata:
        commands += struct.pack("<4I", LC_FUNCTION_STARTS, 16, 0, 4)
        commands += struct.pack("<4I", LC_DATA_IN_CODE, 16, 0, 4)
    commands += struct.pack("<4I", LC_CODE_SIGNATURE, 16, signature_offset, blob_size)
    assert len(commands) == sizeofcmds, (len(commands), sizeofcmds)

    body = struct.pack("<8I", 0xFEEDFACF, 0x0100000C, 0x80000002, 2,
                       len(command_sizes), sizeofcmds, 0x200085, 0)
    body += commands + bytes(slack) + b"\xaa" * text_size
    body += bytes(signature_offset - len(body))
    assert len(body) == signature_offset, (len(body), signature_offset)
    return body + superblob(signature_offset, body)


def run(script, *arguments):
    return subprocess.run([sys.executable, str(script), *map(str, arguments)],
                          capture_output=True, text=True)


def patch(source, destination, *extra):
    return run(PATCHER, source, "-o", destination, "--apply", *extra)


def refused(result, needle):
    assert result.returncode != 0, f"expected a refusal, got exit 0:\n{result.stdout}"
    assert needle in result.stdout + result.stderr, \
        f"refusal did not mention {needle!r}:\n{result.stdout}{result.stderr}"


def conclude(blob, hook_path="/usr/lib/lhook"):
    """Assert every shape keeps the invariants the device depends on."""
    ncmds, sizeofcmds = struct.unpack_from("<II", blob, 16)
    commands = patch_launchd.parse_commands(blob, ncmds)
    ceiling = patch_launchd.first_text_section_offset(blob, ncmds)
    end = 32 + sizeofcmds
    assert end <= ceiling, "load commands overrun the first __TEXT section"
    assert blob[end:ceiling] == bytes(ceiling - end), "tail after the block is not zero padding"
    for _, offset, size in commands:
        assert size % 8 == 0, f"command at 0x{offset:x} is not 8-byte aligned"
    assert commands[-1][0] == patch_launchd.LC_LOAD_WEAK_DYLIB, "hook command is not last"
    _, offset, size = commands[-1]
    assert blob[offset + 24:offset + size].rstrip(b"\0") == hook_path.encode(), \
        "hook command does not name the expected path"
    return commands, end


def main():
    with tempfile.TemporaryDirectory(prefix="l8-launchd-patch-") as temporary:
        work = pathlib.Path(temporary)

        # 1. Without the flag, a launchd-sized slack is a refusal, not a guess.
        stock = synthetic_macho(slack=16)
        command_size = len(patch_launchd.build_command("/usr/lib/lhook"))
        (work / "stock").write_bytes(stock)
        refused(patch(work / "stock", work / "nope"), "Path must be at most")

        # 2. With the flag it fits, and only the two metadata commands went.
        result = patch(work / "stock", work / "reclaimed", "--reclaim-metadata")
        assert result.returncode == 0, result.stdout + result.stderr
        reclaimed = (work / "reclaimed").read_bytes()
        assert len(reclaimed) == len(stock), "file size changed"
        before = patch_launchd.parse_commands(stock, struct.unpack_from("<I", stock, 16)[0])
        stock_sizeofcmds = struct.unpack_from("<I", stock, 20)[0]
        commands, _ = conclude(reclaimed)
        stock_blobs = [stock[o:o + s] for _, o, s in before]
        kept = [bytes(reclaimed[o:o + s]) for _, o, s in commands[:-1]]
        assert kept == [b for b in stock_blobs if b[:4] not in
                        (struct.pack("<I", LC_FUNCTION_STARTS),
                         struct.pack("<I", LC_DATA_IN_CODE))], \
            "a kept command changed, or the wrong command was dropped"
        assert [c[0] for c in commands].count(LC_FUNCTION_STARTS) == 0
        assert [c[0] for c in commands].count(LC_DATA_IN_CODE) == 0
        assert struct.unpack_from("<I", reclaimed, 16)[0] == len(before) - 1, "ncmds is not -1"
        assert struct.unpack_from("<I", reclaimed, 20)[0] \
            == stock_sizeofcmds - 32 + command_size, "sizeofcmds is not -drops +hook"

        # 3. The rehash clears the stale slot, and the byte-diff proof accepts it.
        assert run(RESIGN, work / "reclaimed", "--apply").returncode == 0
        verified = run(VERIFY, work / "stock", work / "reclaimed")
        assert verified.returncode == 0, verified.stdout + verified.stderr
        assert "stale page hashes:     0" in verified.stdout

        # 4. ...and still rejects one stray byte outside the permitted regions.
        # The byte goes a full page into __text, so it is neither in page 0
        # (whose ncmds/sizeofcmds change is permitted) nor in the signature;
        # the page hash is repaired first, so the byte diff is the only check
        # left that can catch it.
        fresh = bytearray((work / "reclaimed").read_bytes())
        text_start = patch_launchd.first_text_section_offset(
            fresh, struct.unpack_from("<I", fresh, 16)[0])
        stray = text_start + PAGE
        fresh[stray] ^= 0xFF
        (work / "stray").write_bytes(bytes(fresh))
        assert run(RESIGN, work / "stray", "--apply").returncode == 0, \
            "could not repair the page hash of the tampered image"
        rejected = run(VERIFY, work / "stock", work / "stray")
        rejected_output = rejected.stdout + rejected.stderr
        assert rejected.returncode != 0, "a stray byte outside every region was accepted"
        assert "unexpected changed region(s)" in rejected_output, \
            f"rejected for another reason than the byte diff:\n{rejected_output}"
        assert "page hashes do not match" not in rejected_output, \
            f"the page hash, not the byte diff, rejected this:\n{rejected_output}"

        # 5. A stale page hash is still a failure on its own.
        stale = bytearray((work / "reclaimed").read_bytes())
        stale[stray] ^= 0xFF
        (work / "stale").write_bytes(bytes(stale))
        stale_result = run(VERIFY, work / "stock", work / "stale")
        assert stale_result.returncode != 0, "a stale page hash was accepted"
        assert "stale page hashes:     1" in stale_result.stdout, \
            f"the tampered page was not reported stale:\n{stale_result.stdout}"

        # 6. Slack that already fits is left alone: no metadata is discarded.
        roomy = synthetic_macho(slack=128)
        (work / "roomy").write_bytes(roomy)
        assert patch(work / "roomy", work / "roomy-hooked",
                     "--reclaim-metadata").returncode == 0
        appended = (work / "roomy-hooked").read_bytes()
        roomy_commands, _ = conclude(appended)
        assert [c[0] for c in roomy_commands].count(LC_FUNCTION_STARTS) == 1, \
            "the flag discarded metadata on a binary that did not need the room"
        assert struct.unpack_from("<I", appended, 16)[0] == \
            struct.unpack_from("<I", roomy, 16)[0] + 1, "append shape did not add one command"
        assert run(RESIGN, work / "roomy-hooked", "--apply").returncode == 0
        roomy_verified = run(VERIFY, work / "roomy", work / "roomy-hooked")
        assert roomy_verified.returncode == 0, roomy_verified.stdout + roomy_verified.stderr

        # 6. Nothing to reclaim and no room: refuse rather than improvise.
        bare = synthetic_macho(slack=16, metadata=False)
        (work / "bare").write_bytes(bare)
        refused(patch(work / "bare", work / "bare-hooked", "--reclaim-metadata"),
                "cannot carry")

        # 7. A path longer than the reclaimed room is refused, not truncated.
        long_path = "/usr/lib/" + "x" * 40
        refused(patch(work / "stock", work / "long", "--reclaim-metadata",
                      "--path", long_path), "cannot carry")

        # 8. Patching an already-patched image is refused instead of doubling it.
        refused(patch(work / "reclaimed", work / "twice", "--reclaim-metadata"),
                "already a load command")

        # 9. The real binary, when the operator points at it.
        real = os.environ.get("L18_LAUNCHD")
        if not real:
            print("SKIP: L18_LAUNCHD unset; the 22H390 /sbin/launchd chain was not re-run")
        else:
            source = pathlib.Path(real)
            (work / "real.orig").write_bytes(source.read_bytes())
            assert patch(work / "real.orig", work / "real.hooked",
                         "--reclaim-metadata").returncode == 0
            assert run(RESIGN, work / "real.hooked", "--apply").returncode == 0
            real_verified = run(VERIFY, work / "real.orig", work / "real.hooked")
            assert real_verified.returncode == 0, real_verified.stdout + real_verified.stderr
            print(f"PASS: {source.name} patched, rehashed and byte-diff verified")

    print("PASS: append and reclaim shapes, refusals, alignment, zero padding, "
          "page hashes, stray-byte rejection, idempotency")


if __name__ == "__main__":
    main()
