#!/usr/bin/env python3
"""Prove a patched launchd differs from stock in exactly the intended places.

`codesign -v` passing says the signature is self-consistent. It does not say we
changed only what we meant to change. A stray write elsewhere in the file would
still validate, because the fixup recomputes whatever is there.

So this compares byte ranges instead. Four regions are expected to differ:

  offset 16          ncmds
  offset 20          sizeofcmds
  the command block  the appended LC_LOAD_WEAK_DYLIB itself
  two code slots     SHA-256 of the header page and the command page

One shape change is recognised: on a binary whose own slack cannot hold the
command (iOS 18.7.12 launchd has 16 bytes for a 40-byte load), the patcher drops
LC_FUNCTION_STARTS and LC_DATA_IN_CODE and rewrites the block compactly. Then
the expected difference is that single rewritten region, and the command list is
checked to be exactly the stock list minus those two plus the hook. A drop of
anything else, or a byte change outside the region, fails here.

Anything else that differs is a bug, and this exits non-zero if it finds one.

    ./verify_diff.py launchd.orig .dev_launchd
"""

import hashlib
import pathlib
import struct
import sys

sys.path.insert(0, str(pathlib.Path(__file__).parent))

import resign_pagehashes
import patch_launchd

HOOK_PATH = "/usr/lib/lhook"


def changed_ranges(a, b):
    """Yield (start, end) for every maximal run of differing bytes."""
    if len(a) != len(b):
        raise SystemExit(f"size differs: {len(a)} vs {len(b)}")
    start = None
    for i in range(len(a)):
        if a[i] != b[i]:
            if start is None:
                start = i
        elif start is not None:
            yield (start, i)
            start = None
    if start is not None:
        yield (start, len(a))


def expected_regions(stock, patched, hook_path=HOOK_PATH):
    """Build the set of byte ranges we intended to change, from the files themselves.

    hook_path exists so the previous-path image can be verified by the same
    rules. Recognising that image during provisioning is only defensible if it
    was checked rather than assumed.
    """
    ncmds_old, size_old = struct.unpack_from("<II", stock, 16)
    ncmds_new, size_new = struct.unpack_from("<II", patched, 16)

    command = patch_launchd.build_command(hook_path)
    stock_commands = patch_launchd.parse_commands(stock, ncmds_old)
    patched_commands = patch_launchd.parse_commands(patched, ncmds_new)

    def command_bytes(blob, commands):
        return [bytes(blob[offset:offset + size]) for _, offset, size in commands]

    regions = {
        (16, 20): f"ncmds {ncmds_old} -> {ncmds_new}",
        (20, 24): f"sizeofcmds {size_old} -> {size_new}",
    }

    if command_bytes(patched, patched_commands) == command_bytes(stock, stock_commands) + [command]:
        # Appended shape: everything already there is untouched, and the new
        # command sits in the zero padding that followed the block.
        if ncmds_new != ncmds_old + 1:
            raise SystemExit(f"ncmds is {ncmds_old} -> {ncmds_new}, expected exactly +1")
        if size_new != size_old + len(command):
            raise SystemExit(f"sizeofcmds is {size_old} -> {size_new}, expected +{len(command)}")

        command_start = 32 + size_old
        command_end = command_start + len(command)
        if stock[command_start:command_end] != bytes(len(command)):
            raise SystemExit("stock load-command pre-image is not zero padding")
        if patched[command_start:command_end] != command:
            raise SystemExit(f"appended command is not the exact weak load for {hook_path}")

        regions[(command_start, command_end)] = \
            f"appended load command ({command_end - command_start} bytes)"
    else:
        # Reclaimed shape: the block is rewritten, so compare the command list
        # rather than a fixed offset. Only the metadata commands may go.
        dropped = [c for c in stock_commands if c[0] in patch_launchd.RECLAIMABLE_METADATA]
        expected = [bytes(stock[offset:offset + size])
                    for cmd, offset, size in stock_commands
                    if cmd not in patch_launchd.RECLAIMABLE_METADATA] + [command]
        if not dropped:
            raise SystemExit("command list changed but no reclaimable metadata was present")
        if command_bytes(patched, patched_commands) != expected:
            raise SystemExit(
                "command list is not the stock list minus the reclaimable metadata "
                f"plus the hook; {len(patched_commands)} commands in the output")
        freed = sum(size for _, _, size in dropped)
        if ncmds_new != ncmds_old - len(dropped) + 1:
            raise SystemExit(
                f"ncmds is {ncmds_old} -> {ncmds_new}, expected "
                f"{ncmds_old - len(dropped) + 1}")
        if size_new != size_old - freed + len(command):
            raise SystemExit(
                f"sizeofcmds is {size_old} -> {size_new}, expected "
                f"{size_old - freed + len(command)}")

        # Every command before the first dropped one keeps its offset and its
        # bytes; from there to the end of the new block is the one region a
        # correct patch may touch. The tail must be zero padding again.
        block_end = 32 + size_new
        ceiling = patch_launchd.first_text_section_offset(patched, ncmds_new)
        if patched[block_end:ceiling] != bytes(ceiling - block_end):
            raise SystemExit("the tail after the rewritten block is not zero padding")
        names = ", ".join(patch_launchd.RECLAIMABLE_NAMES[c[0]] for c in dropped)
        regions[(dropped[0][1], block_end)] = \
            f"rewritten load commands, dropped {names} ({block_end - dropped[0][1]} bytes)"

    # Code slots for every page whose contents moved.
    sig_offset, _ = resign_pagehashes.find_code_signature(patched)
    for cd in resign_pagehashes.find_code_directories(patched, sig_offset):
        (_, _, _, _, hash_offset, _, _, n_code,
         code_limit, hash_size, _, _, page_shift, _) = \
            struct.unpack_from(">IIIIIIIIIBBBBI", patched, cd)
        page_size = 1 << page_shift
        slots_base = cd + hash_offset
        # Every page holding a permitted change, taking both ends of each
        # region so the two shapes need no separate rule here.
        pages = set()
        for start, end in regions:
            pages.update({start // page_size, (end - 1) // page_size})
        for page in pages:
            if page >= n_code:
                continue
            at = slots_base + page * hash_size
            regions[(at, at + hash_size)] = f"code slot {page} (page hash)"
    return regions


def main():
    if len(sys.argv) not in (3, 4):
        raise SystemExit(f"usage: {sys.argv[0]} <stock> <patched> [hook-path]")

    stock = pathlib.Path(sys.argv[1]).read_bytes()
    patched = pathlib.Path(sys.argv[2]).read_bytes()
    hook_path = sys.argv[3] if len(sys.argv) == 4 else HOOK_PATH

    expected = expected_regions(stock, patched, hook_path)
    actual = list(changed_ranges(stock, patched))

    print(f"file size        {len(stock)} both\n")
    print("permitted regions:")
    for (start, end), text in sorted(expected.items()):
        print(f"      0x{start:06x}..0x{end:06x}  {end - start:>4} bytes  {text}")

    # Membership is tested per byte against the union of permitted regions.
    # Testing containment per run is wrong: two adjacent code slots form one
    # contiguous permitted area, and a changed run that crosses the boundary
    # between them belongs to neither run individually while still being fine.
    permitted = set()
    for start, end in expected:
        permitted.update(range(start, end))

    print("\nchanged regions:")
    unexpected = []
    for start, end in actual:
        labels = {text for (e_start, e_end), text in expected.items()
                  if start < e_end and end > e_start}
        stray = [i for i in range(start, end) if i not in permitted]
        mark = "!!!" if stray else "OK "
        note = ", ".join(sorted(labels)) if labels else "UNEXPECTED"
        if stray:
            note = f"{len(stray)} byte(s) outside every permitted region"
        print(f"  {mark} 0x{start:06x}..0x{end:06x}  {end - start:>4} bytes  {note}")
        if stray:
            unexpected.append((start, end))

    print()
    total = sum(e - s for s, e in actual)
    print(f"total bytes differing: {total} across {len(actual)} region(s)")

    # The page hashes must actually be correct, not merely present.
    sig_offset, _ = resign_pagehashes.find_code_signature(bytearray(patched))
    check = bytearray(patched)
    stale = 0
    for cd in resign_pagehashes.find_code_directories(check, sig_offset):
        stale += resign_pagehashes.rehash_directory(check, cd, verbose=False)
    print(f"stale page hashes:     {stale} (must be 0)")

    if unexpected:
        raise SystemExit(f"\nFAIL: {len(unexpected)} unexpected changed region(s)")
    if stale:
        raise SystemExit("\nFAIL: page hashes do not match the file contents")
    print("\nPASS: only the intended bytes differ, and the hashes are correct")


if __name__ == "__main__":
    main()
