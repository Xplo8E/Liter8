#!/usr/bin/env python3
"""Unit tests for scripts/hybrid_macho_fix.py."""

from __future__ import annotations

import contextlib
import io
import json
import os
import plistlib
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import hybrid_macho_fix as hmf  # noqa: E402


PAGE_SIZE = 0x4000


def _align(val: int, align: int = PAGE_SIZE) -> int:
    return (val + align - 1) & ~(align - 1)


def _pack_sec(
    sectname: str,
    segname: str,
    addr: int,
    size: int,
    offset: int,
    align_pow2: int = 2,
    flags: int = 0,
    reserved1: int = 0,
    reserved2: int = 0,
) -> bytes:
    return struct.pack(
        "<16s16sQQIIIIIIII",
        sectname.encode("ascii").ljust(16, b"\x00"),
        segname.encode("ascii").ljust(16, b"\x00"),
        addr,
        size,
        offset,
        align_pow2,
        0,
        0,
        flags,
        reserved1,
        reserved2,
        0,
    )


def _pack_seg(
    segname: str,
    vmaddr: int,
    vmsize: int,
    fileoff: int,
    filesize: int,
    maxprot: int,
    initprot: int,
    sections: list[bytes],
    flags: int = 0,
) -> bytes:
    cmdsize = 72 + 80 * len(sections)
    head = struct.pack(
        "<II16sQQQQiiii",
        hmf.LC_SEGMENT_64,
        cmdsize,
        segname.encode("ascii").ljust(16, b"\x00"),
        vmaddr,
        vmsize,
        fileoff,
        filesize,
        maxprot,
        initprot,
        len(sections),
        flags,
    )
    return head + b"".join(sections)


def _pack_lc_dylib(cmd: int, path: str, cur_ver: int = 0x10000, compat_ver: int = 0x10000) -> bytes:
    raw_str = path.encode("utf-8") + b"\x00"
    raw_len = (24 + len(raw_str) + 7) & ~7
    return struct.pack("<IIIIII", cmd, raw_len, 24, 2, cur_ver, compat_ver) + raw_str.ljust(raw_len - 24, b"\x00")


def _encode_adrp(rd: int, pc: int, target_page: int) -> int:
    return hmf._encode_adrp(rd, pc, target_page)


def _encode_add(rd: int, rn: int, imm12: int) -> int:
    return hmf._encode_add_imm12(rd, rn, imm12)


def _encode_ldr64(rt: int, rn: int, imm12_bytes: int) -> int:
    assert imm12_bytes % 8 == 0
    return 0xF9400000 | (((imm12_bytes // 8) & 0xFFF) << 10) | ((rn & 0x1F) << 5) | (rt & 0x1F)


def _encode_b_or_bl(is_link: bool, pc: int, target: int) -> int:
    return hmf._encode_branch26(is_link, pc, target)


def _encode_userland24_rebase(target_off: int, next_words: int = 0) -> int:
    return (
        (0 << 63)
        | (0 << 62)
        | ((next_words & 0xFF) << 51)
        | (target_off & 0xFFFFFFFFF)
    )


def _encode_userland24_auth_rebase(target_off: int, key: int, addr_div: bool, diversity: int, next_words: int = 0) -> int:
    return (
        (1 << 63)
        | (0 << 62)
        | ((next_words & 0x7FF) << 51)
        | ((key & 0x3) << 49)
        | ((1 if addr_div else 0) << 48)
        | ((diversity & 0xFFFF) << 32)
        | (target_off & 0xFFFFFFFF)
    )


def _encode_userland24_bind(ordinal: int, next_words: int = 0, addend: int = 0) -> int:
    return (
        (0 << 63)
        | (1 << 62)
        | ((next_words & 0x7FF) << 51)
        | ((addend & 0xFF) << 32)
        | (ordinal & 0xFFFFFF)
    )


def _encode_userland24_auth_bind(ordinal: int, key: int, addr_div: bool, diversity: int, next_words: int = 0) -> int:
    return (
        (1 << 63)
        | (1 << 62)
        | ((next_words & 0x7FF) << 51)
        | ((key & 0x3) << 49)
        | ((1 if addr_div else 0) << 48)
        | ((diversity & 0xFFFF) << 32)
        | (ordinal & 0xFFFFFF)
    )


def _build_chained_fixups_blob(
    seg_starts_and_offsets: list[tuple[int, int, list[int]]],
    imports: list[tuple[int, str, bool]],
    page_size: int = PAGE_SIZE,
) -> bytes:
    """Build an ARM64E_USERLAND24 LC_DYLD_CHAINED_FIXUPS blob.

    seg_starts_and_offsets: list of (seg_vmaddr, page_index, [page_offset, ...]) per segment.
    """
    header_size = 28
    # Compute seg_count entries
    # First build sym pool + imports table
    sym_pool = bytearray(b"\x00")
    imp_recs = bytearray()
    for lib_ord, name, weak in imports:
        noff = len(sym_pool)
        sym_pool.extend(name.encode("utf-8") + b"\x00")
        word = ((lib_ord & 0xFF)) | ((1 if weak else 0) << 8) | ((noff & 0x7FFFFF) << 9)
        imp_recs.extend(struct.pack("<I", word))

    starts_entries: list[bytes] = []
    for seg_vm, page_offsets_map in seg_starts_and_offsets:
        if not page_offsets_map:
            starts_entries.append(b"")
            continue
        max_pg = max(page_offsets_map.keys())
        page_count = max_pg + 1
        starts = [hmf.DYLD_CHAINED_PTR_START_NONE] * page_count
        for pg, first_off in page_offsets_map.items():
            starts[pg] = first_off
        entry = bytearray(struct.pack("<IHHQIH", 22 + page_count * 2, page_size, hmf.DYLD_CHAINED_PTR_ARM64E_USERLAND24, 0, 0, page_count))
        for st in starts:
            entry.extend(struct.pack("<H", st))
        while len(entry) % 4 != 0:
            entry.append(0)
        starts_entries.append(bytes(entry))

    starts_table = bytearray(struct.pack("<I", len(seg_starts_and_offsets)))
    starts_table.extend(b"\x00" * (4 * len(seg_starts_and_offsets)))
    for idx, entry in enumerate(starts_entries):
        if entry:
            struct.pack_into("<I", starts_table, 4 + idx * 4, len(starts_table))
            starts_table.extend(entry)
    while len(starts_table) % 8 != 0:
        starts_table.append(0)

    starts_off = (header_size + 7) & ~7
    imports_off = starts_off + len(starts_table)
    symbols_off = imports_off + len(imp_recs)
    hdr = struct.pack(
        "<7I",
        0,
        starts_off,
        imports_off,
        symbols_off,
        len(imports),
        hmf.DYLD_CHAINED_IMPORT,
        0,  # symbols_format = 0 (uncompressed)
    )
    out = bytearray(hdr.ljust(starts_off, b"\x00"))
    out.extend(starts_table)
    out.extend(imp_recs)
    out.extend(sym_pool)
    return bytes(out)


def _assemble_standalone_macho(
    *,
    filetype: int = hmf.MH_BUNDLE,
    flags: int = hmf.MH_TWOLEVEL,
    segs_spec: list[tuple[str, int, int, int, int, int, int, list[tuple[str, int, int, int, int, int, int]], bytes]],
    extra_cmds: list[bytes] | None = None,
    linkedit_bytes: bytes = b"",
    linkedit_vm_override: int | None = None,
    linkedit_fo_override: int | None = None,
    codesign: bool = False,
    tmp_dir: Path | None = None,
) -> bytes:
    """Build a synthetic 64-bit ARM64e Mach-O from explicit segment specs & payloads."""
    cmds = list(extra_cmds or [])
    seg_cmds: list[bytes] = []
    max_file_end = 0
    max_vm_end = 0
    for segname, vmaddr, vmsize, fileoff, filesize, maxprot, initprot, secs, payload in segs_spec:
        sec_blobs = [
            _pack_sec(sn, segname, sa, ss, so, align_p, sflags, r1, r2)
            for sn, sa, ss, so, align_p, sflags, r1, r2 in secs
        ]
        seg_cmds.append(_pack_seg(segname, vmaddr, vmsize, fileoff, filesize, maxprot, initprot, sec_blobs))
        if filesize:
            max_file_end = max(max_file_end, fileoff + filesize)
        max_vm_end = max(max_vm_end, vmaddr + vmsize)

    le_fo = linkedit_fo_override if linkedit_fo_override is not None else _align(max_file_end)
    le_vm = linkedit_vm_override if linkedit_vm_override is not None else _align(max_vm_end)
    le_cmd = _pack_seg(
        "__LINKEDIT",
        le_vm,
        max(PAGE_SIZE, _align(len(linkedit_bytes))),
        le_fo,
        len(linkedit_bytes),
        1,
        1,
        [],
    )
    all_cmds = seg_cmds + [le_cmd] + cmds
    cmds_blob = b"".join(all_cmds)
    total_size = le_fo + len(linkedit_bytes)
    buf = bytearray(total_size)
    buf[0:32] = struct.pack(
        "<IIIIIIII",
        hmf.MH_MAGIC_64,
        hmf.CPU_TYPE_ARM64,
        hmf.CPU_SUBTYPE_ARM64E,
        filetype,
        len(all_cmds),
        len(cmds_blob),
        flags,
        0,
    )
    buf[32:32 + len(cmds_blob)] = cmds_blob
    for _sn, _vm, _vs, fo, fsz, _mp, _ip, _secs, payload in segs_spec:
        if fsz and payload:
            end_write = min(len(payload), fsz)
            start_in_seg = (32 + len(cmds_blob)) if fo == 0 else 0
            if end_write > start_in_seg:
                buf[fo + start_in_seg:fo + end_write] = payload[start_in_seg:end_write]
    if linkedit_bytes:
        buf[le_fo:le_fo + len(linkedit_bytes)] = linkedit_bytes

    if codesign and tmp_dir is not None:
        p = tmp_dir / "signed.macho"
        p.write_bytes(bytes(buf))
        hmf._sign_adhoc(p, identifier="com.apple.test.macho")
        return p.read_bytes()
    return bytes(buf)


def _encode_slide5_ptr(
    shared_region_start: int,
    target_va: int,
    *,
    auth: bool = False,
    key_is_data: bool = False,
    addr_div: bool = False,
    diversity: int = 0,
    next_words: int = 0,
) -> int:
    delta = target_va - shared_region_start
    assert 0 <= delta < (1 << 34)
    val = ((next_words & 0x7FF) << 52) | (delta & 0x3FFFFFFFF)
    if auth:
        val |= (1 << 63)
        val |= ((1 if key_is_data else 0) << 51)
        val |= ((1 if addr_div else 0) << 50)
        val |= ((diversity & 0xFFFF) << 34)
    return val


def _build_synthetic_dsc(root: Path) -> dict[str, Any]:
    """Create a synthetic split arm64e dyld shared cache directory with slide_info5.

    Layout in shared region starting at 0x180000000:
      Main cache (dyld_shared_cache_arm64e):
        0x180000000..0x180008000 (file 0x0000..0x8000): Header + RO images
          0x180004000: TargetPlugin __TEXT
        0x180010000..0x180018000 (file 0x8000..0x10000): libobjc __TEXT & __OBJC_RO
        0x180020000..0x180028000 (file 0x10000..0x18000): libFoo __TEXT (incl. _foo_func stub/target)
        0x180030000..0x180040000 (file 0x18000..0x28000): RW Data (slide_info5)
          0x180030000: libobjc __DATA_CONST (__objc_scoffs)
          0x180034000: TargetPlugin __AUTH_CONST
          0x180038000: TargetPlugin __DATA_CONST
          0x18003C000: libFoo __DATA (__foo_global, __objc_class)
        0x180040000..0x180050000 (file 0x28000..0x38000): TargetPlugin __DATA & __LINKEDIT
      Subcache .01 (dyld_shared_cache_arm64e.01):
        0x18A000000..0x18A008000 (file 0x4000..0xC000 in .01):
          TargetPlugin __DATA (out-of-order VM? No, put TargetPlugin __DATA at 0x18002C000 so VM is out of order!)
          + __LINKEDIT slice (shared across images in .01!) at 0x18A004000!
    Wait: let's make TargetPlugin segments genuinely out-of-order AND split across main + .01!
      - TargetPlugin __TEXT        @ 0x180004000 (main)
      - TargetPlugin __DATA_CONST  @ 0x180034000 (main RW slide5)
      - TargetPlugin __AUTH_CONST  @ 0x180038000 (main RW slide5)
      - TargetPlugin __DATA        @ 0x18002C000 (in .01! VM < __DATA_CONST -> out of order!)
      - TargetPlugin __LINKEDIT    @ 0x18A004000 (in .01!)
    AND libFoo __TEXT is at 0x189000000 (>128MB from TargetPlugin __TEXT 0x180004000!)
    Wait: B/BL range is +-128MB (0x08000000), so let's place libFoo __TEXT at 0x189004000 (distance ~0x09000000 > 128MB!)
    Wait: TargetPlugin uses bl to an OOB island inside __TEXT? No, in DSC, OOB branch is a literal `B`/`BL` targeting outside TargetPlugin `__TEXT`! Wait: `bl` range is +-128MB, so a single `BL` from `0x180004xxx` can reach `0x185004000` (outside `__TEXT`, inside DSC `libFoo` or a DSC branch island at `0x185004000`)! Let's place `libFoo` at `0x184004000` (64 MB away -> reachable by 26-bit `BL` from `0x180004xxx`, and well outside `TargetPlugin`'s `__TEXT`!), OR have a branch island at `0x184004000`!
    """
    shared_start = 0x180000000

    # --- Virtual addresses ---
    target_text_va = 0x180004000      # main @ fo 0x4000
    libobjc_text_va = 0x180008000     # main @ fo 0x8000
    libobjc_ro_va = 0x18000C000       # main @ fo 0xC000 (selector pool!)
    target_data_va = 0x18002C000      # .01 @ fo 0x4000 (out-of-order relative to DATA_CONST 0x180034000!)
    libobjc_dc_va = 0x180030000       # main RW @ fo 0x10000 (slide_info5 region)
    target_dc_va = 0x180034000        # main RW @ fo 0x14000 (slide_info5 region)
    target_ac_va = 0x180038000        # main RW @ fo 0x18000 (slide_info5 region)
    libfoo_data_va = 0x18003C000      # main RW @ fo 0x1C000
    libfoo_text_va = 0x180024000      # .01 @ fo 0x8000 (< libfoo_data_va 0x18003C000, outside TargetPlugin __TEXT!)
    shared_le_va = 0x18A000000        # .01 @ fo 0xC000

    # --- Main file mappings ---
    # Map 0 (RX): va 0x180000000, sz 0x10000, fo 0x0000
    # Map 1 (RW slide5): va 0x180030000, sz 0x10000, fo 0x10000
    # .01 mappings:
    # Map A (RW): va 0x18002C000, sz 0x4000, fo 0x4000
    # Map B (RX): va 0x180024000, sz 0x4000, fo 0x8000
    # Map C (RO LINKEDIT): va 0x18A000000, sz 0x8000, fo 0xC000

    main_buf = bytearray(0x20000)
    sub_buf = bytearray(0x14000)

    def put_main(va: int, data: bytes) -> None:
        if 0x180000000 <= va < 0x180010000:
            fo = va - 0x180000000
        elif 0x180030000 <= va < 0x180040000:
            fo = 0x10000 + (va - 0x180030000)
        else:
            raise AssertionError(f"bad main va {va:#x}")
        main_buf[fo:fo + len(data)] = data

    def put_sub(va: int, data: bytes) -> None:
        if 0x18002C000 <= va < 0x180030000:
            fo = 0x4000 + (va - 0x18002C000)
        elif 0x180024000 <= va < 0x180028000:
            fo = 0x8000 + (va - 0x180024000)
        elif 0x18A000000 <= va < 0x18A008000:
            fo = 0xC000 + (va - 0x18A000000)
        else:
            raise AssertionError(f"bad sub va {va:#x}")
        sub_buf[fo:fo + len(data)] = data

    # --- 1) Populate libobjc selector pool in __OBJC_RO (0x18000C000) ---
    sel_base_va = libobjc_ro_va
    pool_buf = bytearray(b"init\x00helloWorld:\x00extraSelector:\x00")
    put_main(libobjc_ro_va, bytes(pool_buf))
    off_sel_init = 0
    off_sel_hello = pool_buf.index(b"helloWorld:")
    off_sel_extra = pool_buf.index(b"extraSelector:")

    # --- 2) Populate libFoo exports & symbols (+ a DSC branch island at libfoo_text_va + 0x1800) ---
    foo_func_va = libfoo_text_va + 0x1000
    put_sub(foo_func_va, struct.pack("<I", 0xD65F03C0))  # ret
    foo_island_va = libfoo_text_va + 0x1800
    put_sub(
        foo_island_va,
        struct.pack(
            "<3I",
            _encode_adrp(16, foo_island_va, foo_func_va & ~0xFFF),
            _encode_add(16, 16, foo_func_va & 0xFFF),
            0xD61F0200,  # br x16
        ),
    )
    foo_global_va = libfoo_data_va + 0x40
    foo_class_va = libfoo_data_va + 0x80
    foo_dsc_got_va = libfoo_data_va + 0x100
    put_main(foo_global_va, struct.pack("<Q", 0xCAFEBABE))
    put_main(foo_class_va, b"\x00" * 32)
    put_main(foo_dsc_got_va, struct.pack("<Q", _encode_slide5_ptr(shared_start, foo_global_va)))

    foo_exports = {
        "_foo_func": ("VA", 0, foo_func_va),
        "_foo_global": ("VA", 0, foo_global_va),
        "_OBJC_CLASS_$_FooBase": ("VA", 0, foo_class_va),
    }
    foo_trie = hmf._build_exports_trie(foo_exports, libfoo_text_va)
    foo_trie_fo = 0x1000
    foo_trie_va = shared_le_va + foo_trie_fo
    put_sub(foo_trie_va, foo_trie)

    foo_cmds = [
        _pack_seg("__TEXT", libfoo_text_va, 0x4000, 0x8000, 0x4000, 5, 5, [
            _pack_sec("__text", "__TEXT", foo_func_va, 0x40, 0x9000, 2, hmf.S_ATTR_PURE_INSTRUCTIONS | hmf.S_ATTR_SOME_INSTRUCTIONS),
        ]),
        _pack_seg("__DATA", libfoo_data_va, 0x4000, 0x1C000, 0x4000, 3, 3, []),
        _pack_seg("__LINKEDIT", shared_le_va, 0x8000, 0xC000, 0x8000, 1, 1, []),
        struct.pack("<IIII", hmf.LC_DYLD_EXPORTS_TRIE, 16, 0xC000 + foo_trie_fo, len(foo_trie)),
    ]
    foo_hdr = struct.pack(
        "<IIIIIIII", hmf.MH_MAGIC_64, hmf.CPU_TYPE_ARM64, hmf.CPU_SUBTYPE_ARM64E, hmf.MH_DYLIB,
        len(foo_cmds), sum(len(c) for c in foo_cmds), hmf.MH_DYLIB_IN_CACHE, 0
    )
    put_sub(libfoo_text_va, foo_hdr + b"".join(foo_cmds))

    # --- 3) Populate libobjc.A.dylib ---
    objc_msg_send_va = libobjc_text_va + 0x1000
    put_main(objc_msg_send_va, struct.pack("<I", 0xD65F03C0))
    objc_exports = {"_objc_msgSend": ("VA", 0, objc_msg_send_va)}
    objc_trie = hmf._build_exports_trie(objc_exports, libobjc_text_va)
    objc_trie_fo = 0x2000
    objc_trie_va = shared_le_va + objc_trie_fo
    put_sub(objc_trie_va, objc_trie)

    # __objc_scoffs: 2 qwords: version(0?), slide5 pointer to sel_base_va
    scoffs_va = libobjc_dc_va + 0x100
    objc_cmds = [
        _pack_seg("__TEXT", libobjc_text_va, 0x4000, 0x8000, 0x4000, 5, 5, []),
        _pack_seg("__OBJC_RO", libobjc_ro_va, 0x4000, 0xC000, 0x4000, 1, 1, []),
        _pack_seg("__DATA_CONST", libobjc_dc_va, 0x4000, 0x10000, 0x4000, 3, 1, [
            _pack_sec("__objc_scoffs", "__DATA_CONST", scoffs_va, 16, 0x10100, 3),
        ]),
        _pack_seg("__LINKEDIT", shared_le_va, 0x8000, 0xC000, 0x8000, 1, 1, []),
        struct.pack("<IIII", hmf.LC_DYLD_EXPORTS_TRIE, 16, 0xC000 + objc_trie_fo, len(objc_trie)),
    ]
    objc_hdr = struct.pack(
        "<IIIIIIII", hmf.MH_MAGIC_64, hmf.CPU_TYPE_ARM64, hmf.CPU_SUBTYPE_ARM64E, hmf.MH_DYLIB,
        len(objc_cmds), sum(len(c) for c in objc_cmds), hmf.MH_DYLIB_IN_CACHE, 0
    )
    put_main(libobjc_text_va, objc_hdr + b"".join(objc_cmds))

    # --- 4) Build TargetPlugin Mach-O ---
    # Segments in TargetPlugin (intentionally non-canonical VM order: DATA_CONST, AUTH_CONST, DATA before AUTH_CONST end):
    #   __TEXT       @ 0x180004000 (size 0x4000, sections start at +0x1000)
    #   __DATA_CONST @ 0x180034000 (size 0x1000 - non-16K aligned vmsize!)
    #   __AUTH_CONST @ 0x180038000 (size 0x1000)
    #   __DATA       @ 0x18002C000 (size 0x1000 - out of VM order!)
    #   __LINKEDIT   @ 0x18A000000
    t_text_sec_va = target_text_va + 0x1000
    t_auth_stubs_va = target_text_va + 0x1400
    t_objc_stubs_va = target_text_va + 0x1440
    t_methname_va = target_text_va + 0x1500
    t_cstring_va = target_text_va + 0x1580
    t_methlist_va = target_text_va + 0x1600

    # __DATA_CONST sections (non-contiguous VM vs __DATA @ 0x18002C000)
    t_got_va = target_dc_va + 0x100          # 16 bytes (2 slots: 1 local cstring, 1 undef _foo_global)
    t_selrefs_va = target_dc_va + 0x200      # 8 bytes (1 slot: "init")
    t_protolist_va = target_dc_va + 0x240    # 8 bytes (1 slot: local proto)
    t_imginfo_va = target_dc_va + 0x280      # 8 bytes (flags=0x59 -> OptimizedByDyld 0x08 + 0x01!)

    # __AUTH_CONST sections
    t_auth_got_va = target_ac_va + 0x100     # 16 bytes (slot 0 -> _foo_func; slot 1 -> _objc_msgSend)

    # __DATA sections (in .01 subcache!)
    t_data_va = target_data_va + 0x100       # local buffer + proto_t + class ref
    t_proto_va = t_data_va
    t_proto_name_va = t_cstring_va           # "MyProto\0" in __cstring

    # Fill __TEXT contents
    # Code at t_text_sec_va:
    # +0x00: BL foo_func_va (OOB branch -> creates __stubs entry!)
    # +0x04: ADRP X1, sel_page; ADD X1, X1, off_sel_extra (external selector ADRP+ADD -> rewritten to ADRP+LDR!)
    # +0x0C: ADRP X8, t_cstring_page; ADD X8, X8, cstr_off (internal ADRP+ADD)
    # +0x14: ADRP X9, foo_global_page; ADD X9, X9, foo_global_off (external GOT mem load -> ADRP+LDR!)
    # +0x1C: RET
    code_words = [
        _encode_b_or_bl(True, t_text_sec_va + 0x00, foo_island_va),
        _encode_adrp(1, t_text_sec_va + 0x04, (sel_base_va + off_sel_extra) & ~0xFFF),
        _encode_add(1, 1, (sel_base_va + off_sel_extra) & 0xFFF),
        _encode_adrp(8, t_text_sec_va + 0x0C, t_cstring_va & ~0xFFF),
        _encode_add(8, 8, t_cstring_va & 0xFFF),
        _encode_adrp(9, t_text_sec_va + 0x14, foo_dsc_got_va & ~0xFFF),
        _encode_ldr64(9, 9, foo_dsc_got_va & 0xFFF),
        0xD65F03C0,
    ]
    put_main(t_text_sec_va, b"".join(struct.pack("<I", w) for w in code_words))

    # __auth_stubs at t_auth_stubs_va (16 bytes): ADRP X17, auth_got; ADD X17, X17, off; LDR X16, [X17]; BRAA X16, X17
    put_main(
        t_auth_stubs_va,
        struct.pack(
            "<4I",
            _encode_adrp(17, t_auth_stubs_va, t_auth_got_va & ~0xFFF),
            _encode_add(17, 17, t_auth_got_va & 0xFFF),
            hmf.ARM64_LDR_X16_X17,
            hmf.ARM64_BRAA_X16_X17,
        ),
    )

    # __objc_stubs at t_objc_stubs_va (32 bytes):
    # ADRP X1, selrefs_page; LDR X1, [X1, off]; ADRP X17, auth_got+8; ADD X17, X17, off; LDR X16, [X17]; BRAA X16, X17; BRK; BRK
    put_main(
        t_objc_stubs_va,
        struct.pack(
            "<8I",
            _encode_adrp(1, t_objc_stubs_va, t_selrefs_va & ~0xFFF),
            _encode_ldr64(1, 1, t_selrefs_va & 0xFFF),
            _encode_adrp(17, t_objc_stubs_va + 8, (t_auth_got_va + 8) & ~0xFFF),
            _encode_add(17, 17, (t_auth_got_va + 8) & 0xFFF),
            hmf.ARM64_LDR_X16_X17,
            hmf.ARM64_BRAA_X16_X17,
            hmf.ARM64_BRK_1,
            hmf.ARM64_BRK_1,
        ),
    )

    put_main(t_methname_va, b"init\x00")
    put_main(t_cstring_va, b"MyProto\x00v16@0:8\x00")
    types_va = t_cstring_va + len(b"MyProto\x00")

    # __objc_methlist at t_methlist_va: 1 DSC-direct 0xc000000f list with 2 entries:
    # Entry 0: sel="init" (existing selref), types="v16@0:8", imp=t_text_sec_va
    # Entry 1: sel="helloWorld:" (creates extra selref!), types="v16@0:8", imp=0
    ml_e0_va = t_methlist_va + 8
    ml_e1_va = t_methlist_va + 20
    ml_blob = struct.pack(
        "<IIiiiii",
        0xC000000F,
        2,
        off_sel_init,
        types_va - (ml_e0_va + 4),
        t_text_sec_va - (ml_e0_va + 8),
        off_sel_hello,
        types_va - (ml_e1_va + 4),
    ) + struct.pack("<i", 0)
    put_main(t_methlist_va, ml_blob)

    # Target __DATA_CONST.__objc_imageinfo flags=0x59
    put_main(t_imginfo_va, struct.pack("<II", 0, 0x59))

    # Target __DATA local proto struct (in .01) + cstring pointer
    # Note: __DATA in .01 is NOT in slide_info5, so put plain unslid pointer to name
    # Wait: _parse/local_protos decodes slide5_ptr on protolist_sec (in __DATA_CONST) and proto+8 (if in slide5 or plain? check!)
    # Actually local_protos does decode_slide5_ptr(name_q) -> if name_va = 0x180001580, delta = 0x1580 -> matches t_cstring_va even as plain delta when high bits=0!
    # Wait: shared_start + (name_q & 0x3ffffffff) when name_q == (t_cstring_va - shared_start)! Let's store (t_cstring_va - shared_start) at t_proto_va + 8!
    put_sub(t_proto_va, struct.pack("<QQ", 0, t_cstring_va - shared_start))

    # Target SYMTAB + DYSYMTAB + INDIRECT_SYMTAB + EXPORTS_TRIE in shared_le_va
    t_sym_strtab = b"\x00_local_sym\x00_target_exp\x00_foo_global\x00_foo_func\x00"
    off_local = 1
    off_exp = t_sym_strtab.index(b"_target_exp")
    off_glob = t_sym_strtab.index(b"_foo_global")
    off_ffn = t_sym_strtab.index(b"_foo_func")
    # 4 syms: 0=local, 1=extdef (_target_exp), 2=undef (_foo_global), 3=undef (_foo_func)
    t_syms = b"".join([
        struct.pack("<IBBHQ", off_local, hmf.N_SECT, 1, 0, t_text_sec_va),
        struct.pack("<IBBHQ", off_exp, hmf.N_SECT | hmf.N_EXT, 1, 0, t_text_sec_va),
        struct.pack("<IBBHQ", off_glob, hmf.N_UNDF | hmf.N_EXT, 0, 0, 0),
        struct.pack("<IBBHQ", off_ffn, hmf.N_UNDF | hmf.N_EXT, 0, 0, 0),
    ])
    # Indirect syms: [0]=LOCAL (__got[0]), [1]=2 (_foo_global for __got[1]), [2]=3 (_foo_func for __auth_got[0]), [3]=LOCAL (__auth_got[1])
    t_inds = struct.pack("<4I", hmf.INDIRECT_SYMBOL_LOCAL, 2, 3, hmf.INDIRECT_SYMBOL_LOCAL)
    t_trie = hmf._build_exports_trie({"_target_exp": ("VA", 0, t_text_sec_va)}, target_text_va)

    t_le_base_fo = 0x3000  # inside shared_le_va (0x18A003000 -> .01 fileoff 0xF000)
    t_symoff = 0xC000 + t_le_base_fo
    t_indoff = t_symoff + len(t_syms)
    t_stroff = t_indoff + len(t_inds)
    t_trieoff = (t_stroff + len(t_sym_strtab) + 7) & ~7
    put_sub(shared_le_va + t_le_base_fo, t_syms + t_inds + t_sym_strtab)
    put_sub(shared_le_va + (t_trieoff - 0xC000), t_trie)

    # Target Mach-O header & load commands (intentionally out of VM order & stale DYSYMTAB!)
    t_cmds = [
        _pack_seg("__TEXT", target_text_va, 0x4000, 0x4000, 0x4000, 5, 5, [
            _pack_sec("__text", "__TEXT", t_text_sec_va, 0x20, 0x5000, 2, hmf.S_ATTR_PURE_INSTRUCTIONS | hmf.S_ATTR_SOME_INSTRUCTIONS),
            _pack_sec("__auth_stubs", "__TEXT", t_auth_stubs_va, 0x10, 0x5400, 2, hmf.S_ATTR_PURE_INSTRUCTIONS | hmf.S_ATTR_SOME_INSTRUCTIONS, reserved1=2),
            _pack_sec("__objc_stubs", "__TEXT", t_objc_stubs_va, 0x20, 0x5440, 5, hmf.S_ATTR_PURE_INSTRUCTIONS | hmf.S_ATTR_SOME_INSTRUCTIONS),
            _pack_sec("__objc_methname", "__TEXT", t_methname_va, 0x10, 0x5500, 0, 0x2),
            _pack_sec("__cstring", "__TEXT", t_cstring_va, 0x20, 0x5580, 0, 0x2),
            _pack_sec("__objc_methlist", "__TEXT", t_methlist_va, len(ml_blob), 0x5600, 2),
        ]),
        _pack_seg("__DATA_CONST", target_dc_va, 0x1000, 0x14000, 0x1000, 3, 1, [
            _pack_sec("__got", "__DATA_CONST", t_got_va, 16, 0x14100, 3, hmf.S_NON_LAZY_SYMBOL_POINTERS, reserved1=0),
            _pack_sec("__objc_selrefs", "__DATA_CONST", t_selrefs_va, 8, 0x14200, 3, 0x10000005),
            _pack_sec("__objc_protolist", "__DATA_CONST", t_protolist_va, 8, 0x14240, 3),
            _pack_sec("__objc_imageinfo", "__DATA_CONST", t_imginfo_va, 8, 0x14280, 2),
        ]),
        _pack_seg("__AUTH_CONST", target_ac_va, 0x1000, 0x18000, 0x1000, 3, 1, [
            _pack_sec("__auth_got", "__AUTH_CONST", t_auth_got_va, 16, 0x18100, 3, hmf.S_NON_LAZY_SYMBOL_POINTERS, reserved1=2),
        ]),
        _pack_seg("__DATA", target_data_va, 0x1000, 0x4000, 0x1000, 3, 3, [
            _pack_sec("__data", "__DATA", t_data_va, 0x40, 0x4100, 3),
        ]),
        _pack_seg("__LINKEDIT", shared_le_va, 0x8000, 0xC000, 0x8000, 1, 1, []),
        _pack_lc_dylib(hmf.LC_LOAD_DYLIB, "/usr/lib/libobjc.A.dylib"),
        _pack_lc_dylib(hmf.LC_LOAD_DYLIB, "/usr/lib/libFoo.dylib"),
        struct.pack("<IIIIII", hmf.LC_SYMTAB, 24, t_symoff, 4, t_stroff, len(t_sym_strtab)),
        # Stale DYSYMTAB bug: iextdefsym=1, nextdef=1, iundefsym=1 (wrong! overlaps extdef!), nundef=0
        struct.pack("<II18I", hmf.LC_DYSYMTAB, 80, 0, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, t_indoff, 4, 0, 0, 0, 0),
        struct.pack("<IIII", hmf.LC_DYLD_EXPORTS_TRIE, 16, t_trieoff, len(t_trie)),
    ]
    t_hdr = struct.pack(
        "<IIIIIIII", hmf.MH_MAGIC_64, hmf.CPU_TYPE_ARM64, hmf.CPU_SUBTYPE_ARM64E, hmf.MH_BUNDLE,
        len(t_cmds), sum(len(c) for c in t_cmds), hmf.MH_TWOLEVEL | hmf.MH_DYLIB_IN_CACHE, 0
    )
    put_main(target_text_va, t_hdr + b"".join(t_cmds))

    # --- 5) Populate slide_info5 pointers in main RW region (0x180030000..0x180040000, 4 pages) ---
    # Page 0 (0x180030000, libobjc): 0x108 -> sel_base_va
    # Page 1 (0x180034000, target __DATA_CONST):
    #   0x100 (__got[0] local) -> t_cstring_va (next=1 -> 0x108)
    #   0x108 (__got[1] bind)  -> foo_global_va (next=31 -> 0x200)
    #   0x200 (__selrefs[0])   -> sel_base_va + off_sel_init (next=8 -> 0x240)
    #   0x240 (__protolist[0]) -> t_proto_va (next=0)
    # Page 2 (0x180038000, target __AUTH_CONST):
    #   0x100 (__auth_got[0])  -> foo_func_va (auth=True, key=IA, addr_div=True, div=0x1234, next=1)
    #   0x108 (__auth_got[1])  -> objc_msg_send_va (auth=True, key=IA, addr_div=True, div=0x0, next=0)
    # Page 3 (0x18003C000, libFoo): NONE
    put_main(scoffs_va, struct.pack("<QQ", 0, _encode_slide5_ptr(shared_start, sel_base_va)))
    put_main(t_got_va, struct.pack(
        "<QQ",
        _encode_slide5_ptr(shared_start, t_cstring_va, next_words=1),
        _encode_slide5_ptr(shared_start, foo_global_va, next_words=(0x200 - 0x108) // 8),
    ))
    put_main(t_selrefs_va, struct.pack("<Q", _encode_slide5_ptr(shared_start, sel_base_va + off_sel_init, next_words=(0x240 - 0x200) // 8)))
    put_main(t_protolist_va, struct.pack("<Q", _encode_slide5_ptr(shared_start, t_proto_va, next_words=0)))
    put_main(t_auth_got_va, struct.pack(
        "<QQ",
        _encode_slide5_ptr(shared_start, foo_func_va, auth=True, key_is_data=False, addr_div=True, diversity=0x1234, next_words=1),
        _encode_slide5_ptr(shared_start, objc_msg_send_va, auth=True, key_is_data=False, addr_div=True, diversity=0x0, next_words=0),
    ))

    # Build slide_info5 header at main offset 0x20000? Let's place slide_info5 inside main_buf after 0x20000!
    slide_off = len(main_buf)
    starts = [0x108, 0x100, 0x100, hmf.DYLD_CHAINED_PTR_START_NONE]
    slide_blob = struct.pack("<IIIIQ4H", 5, PAGE_SIZE, 4, 0, shared_start, *starts)
    main_buf.extend(slide_blob)

    # --- 6) Write DSC headers for main & .01 ---
    # Main header:
    #   magic = "dyld_v1  arm64e\0" (16 bytes)
    #   0x10: mappingOffset, mappingCount
    #   0x18: imagesOffsetOld, imagesCountOld
    #   0xE0: sharedRegionStart
    #   0x138: mappingWithSlideOffset, mappingWithSlideCount
    #   0x188: subCacheArrayOffset, subCacheArrayCount
    #   0x1C0: imagesOffset, imagesCount
    main_maps_off = 0x300
    main_mw_off = 0x340
    main_sub_off = 0x3C0
    main_img_off = 0x400
    main_paths_off = 0x480

    paths = [
        ("/usr/lib/libobjc.A.dylib", libobjc_text_va),
        ("/usr/lib/libFoo.dylib", libfoo_text_va),
        ("/System/Library/Extensions/TargetPlugin", target_text_va),
    ]
    pcur = main_paths_off
    img_recs = bytearray()
    for pstr, iva in paths:
        raw_p = pstr.encode("utf-8") + b"\x00"
        main_buf[pcur:pcur + len(raw_p)] = raw_p
        img_recs.extend(struct.pack("<QQQII", iva, 0, 0, pcur, 0))
        pcur += len(raw_p)

    # Mappings for main (2 entries: RX + RW)
    main_maps = (
        struct.pack("<QQQII", 0x180000000, 0x10000, 0x00000, 5, 5)
        + struct.pack("<QQQII", 0x180030000, 0x10000, 0x10000, 3, 3)
    )
    main_mw = (
        struct.pack("<QQQQQQII", 0x180000000, 0x10000, 0x00000, 0, 0, 0, 0, 0)
        + struct.pack("<QQQQQQII", 0x180030000, 0x10000, 0x10000, slide_off, len(slide_blob), 0, 0, 0)
    )
    main_sub = b"\x00" * 24 + b".01".ljust(32, b"\x00")

    main_buf[0:16] = b"dyld_v1  arm64e\x00"
    struct.pack_into("<II", main_buf, 0x10, main_maps_off, 2)
    struct.pack_into("<Q", main_buf, 0xE0, shared_start)
    struct.pack_into("<II", main_buf, 0x138, main_mw_off, 2)
    struct.pack_into("<II", main_buf, 0x188, main_sub_off, 1)
    struct.pack_into("<II", main_buf, 0x1C0, main_img_off, len(paths))
    main_buf[main_maps_off:main_maps_off + len(main_maps)] = main_maps
    main_buf[main_mw_off:main_mw_off + len(main_mw)] = main_mw
    main_buf[main_sub_off:main_sub_off + len(main_sub)] = main_sub
    main_buf[main_img_off:main_img_off + len(img_recs)] = img_recs

    # Subcache .01 header: 3 mappings (Target DATA, libFoo TEXT, shared LINKEDIT)
    sub_maps_off = 0x300
    sub_maps = (
        struct.pack("<QQQII", 0x18002C000, 0x4000, 0x4000, 3, 3)
        + struct.pack("<QQQII", 0x180024000, 0x4000, 0x8000, 5, 5)
        + struct.pack("<QQQII", 0x18A000000, 0x8000, 0xC000, 1, 1)
    )
    sub_buf[0:16] = b"dyld_v1  arm64e\x00"
    struct.pack_into("<II", sub_buf, 0x10, sub_maps_off, 3)
    struct.pack_into("<Q", sub_buf, 0xE0, shared_start)
    sub_buf[sub_maps_off:sub_maps_off + len(sub_maps)] = sub_maps

    (root / "dyld_shared_cache_arm64e").write_bytes(bytes(main_buf))
    (root / "dyld_shared_cache_arm64e.01").write_bytes(bytes(sub_buf))
    return {
        "shared_start": shared_start,
        "foo_func_va": foo_func_va,
        "foo_global_va": foo_global_va,
        "objc_msg_send_va": objc_msg_send_va,
        "target_text_va": target_text_va,
    }


class HybridMachOFixTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _build_valid_standalone(self, *, out_of_order: bool = False) -> bytes:
        """Construct a standalone Mach-O with optionally disordered/misaligned segments."""
        # Clean layout:
        # __TEXT       @ 0x0000..0x4000 (fo 0x0000..0x4000)
        # __DATA_CONST @ 0x4000..0x8000 (fo 0x4000..0x8000) [if out_of_order: put __AUTH before __DATA]
        # __AUTH       @ 0x8000..0xC000 (fo 0x8000..0xC000)
        # __DATA       @ 0xC000..0x10000 (fo 0xC000..0x10000)
        if not out_of_order:
            text_vm, dc_vm, auth_vm, data_vm = 0x0, 0x4000, 0x8000, 0xC000
            dc_fo, auth_fo, data_fo = 0x4000, 0x8000, 0xC000
            dc_vsz, auth_vsz, data_vsz = 0x4000, 0x4000, 0x4000
            dc_fsz, auth_fsz, data_fsz = 0x4000, 0x4000, 0x4000
        else:
            # Disordered VM addresses & non-16K aligned sizes/addresses!
            text_vm = 0x0
            dc_vm, dc_vsz, dc_fo, dc_fsz = 0x4000, 0x5000, 0x4000, 0x5000
            auth_vm, auth_vsz, auth_fo, auth_fsz = 0x10000, 0x2000, 0x9000, 0x2000
            data_vm, data_vsz, data_fo, data_fsz = 0xB000, 0x5000, 0xB000, 0x5000

        text_sec_vm = text_vm + 0x1000
        cstr_vm = text_vm + 0x1200
        methname_vm = text_vm + 0x1280
        methtype_vm = text_vm + 0x1300
        methlist_vm = text_vm + 0x1380
        unwind_vm = text_vm + 0x1400

        got_vm = dc_vm + 0x100
        selrefs_vm = dc_vm + 0x200
        imginfo_vm = dc_vm + 0x240

        auth_ptr_vm = auth_vm + 0x100
        data_ptr_vm = data_vm + 0x100

        # __TEXT payload
        text_buf = bytearray(0x4000)
        # ADRP X0, cstr_vm; ADD X0, X0, off
        # ADRP X1, selrefs_vm; LDR X1, [X1, off]
        # RET
        code = struct.pack(
            "<5I",
            _encode_adrp(0, text_sec_vm + 0, cstr_vm & ~0xFFF),
            _encode_add(0, 0, cstr_vm & 0xFFF),
            _encode_adrp(1, text_sec_vm + 8, selrefs_vm & ~0xFFF),
            _encode_ldr64(1, 1, selrefs_vm & 0xFFF),
            0xD65F03C0,
        )
        text_buf[0x1000:0x1000 + len(code)] = code
        text_buf[0x1200:0x1200 + 8] = b"hello!\x00\x00"
        text_buf[0x1280:0x1280 + 8] = b"ping\x00\x00\x00\x00"
        text_buf[0x1300:0x1300 + 8] = b"v16@0:8\x00"
        # 0x8000000c small methlist with 2 entries (entry0 imp=text_sec_vm, entry1 imp=0)
        e0 = methlist_vm + 8
        e1 = methlist_vm + 20
        ml = struct.pack(
            "<IIiiiiii",
            0x8000000C,
            2,
            selrefs_vm - e0,
            methtype_vm - (e0 + 4),
            text_sec_vm - (e0 + 8),
            selrefs_vm - e1,
            methtype_vm - (e1 + 4),
            0,
        )
        text_buf[0x1380:0x1380 + len(ml)] = ml
        # __unwind_info v1 header + 1 personality at +0x1c pointing to text_sec_vm + 0x10
        pers_target = text_sec_vm + 0x10
        unwind = struct.pack("<8I", 1, 0x1C, 0, 0x1C, 1, 0x20, 0, pers_target - text_vm)
        text_buf[0x1400:0x1400 + len(unwind)] = unwind

        # Segment payloads
        dc_buf = bytearray(dc_fsz)
        # __got[0] = bind24 ordinal 0 (_ext_sym), __got[1] = rebase -> cstr_vm
        struct.pack_into(
            "<QQ",
            dc_buf,
            0x100,
            _encode_userland24_bind(0, next_words=1, addend=0),
            _encode_userland24_rebase(cstr_vm, next_words=0),
        )
        # __objc_selrefs[0] = rebase -> methname_vm
        struct.pack_into("<Q", dc_buf, 0x200, _encode_userland24_rebase(methname_vm, next_words=0))
        struct.pack_into("<II", dc_buf, 0x240, 0, 0x50)

        auth_buf = bytearray(auth_fsz)
        struct.pack_into(
            "<QQ",
            auth_buf,
            0x100,
            _encode_userland24_auth_rebase(text_sec_vm, key=0, addr_div=True, diversity=0x1111, next_words=1),
            _encode_userland24_auth_bind(0, key=0, addr_div=True, diversity=0x2222, next_words=0),
        )

        data_buf = bytearray(data_fsz)
        struct.pack_into("<Q", data_buf, 0x100, _encode_userland24_rebase(auth_ptr_vm, next_words=0))

        # Chained fixups & LINKEDIT
        if not out_of_order:
            seg_cf = [
                (text_vm, {}),
                (dc_vm, {0: 0x100}),
                (auth_vm, {0: 0x100}),
                (data_vm, {0: 0x100}),
                (0x10000, {}),
            ]
        else:
            # Segment list order: __TEXT, __DATA_CONST, __AUTH, __DATA, __LINKEDIT
            seg_cf = [
                (text_vm, {}),
                (dc_vm, {0: 0x100}),
                (auth_vm, {0: 0x100}),
                (data_vm, {0: 0x100}),
                (0x15000, {}),
            ]
            # Wait: dc_vm has 0x200 on page 0 -> chain __got[1] (next_words=(0x200-0x108)//8 = 0x1f)!
            struct.pack_into(
                "<Q",
                dc_buf,
                0x108,
                _encode_userland24_rebase(cstr_vm, next_words=(0x200 - 0x108) // 8),
            )

        if not out_of_order:
            struct.pack_into(
                "<Q",
                dc_buf,
                0x108,
                _encode_userland24_rebase(cstr_vm, next_words=(0x200 - 0x108) // 8),
            )

        cf_blob = _build_chained_fixups_blob(seg_cf, [(1, "_ext_sym", False)])
        exp_trie = hmf._build_exports_trie(
            {"_local_fn": ("VA", 0, text_sec_vm), "_stub_sym": ("STUB", 0x8, text_sec_vm + 4, text_sec_vm + 8)},
            text_vm,
        )
        strtab = b"\x00_l\x00_local_fn\x00_ext_sym\x00"
        symtab = b"".join([
            struct.pack("<IBBHQ", 1, hmf.N_SECT, 1, 0, text_sec_vm),
            struct.pack("<IBBHQ", 4, hmf.N_SECT | hmf.N_EXT, 1, 0, text_sec_vm),
            struct.pack("<IBBHQ", 14, hmf.N_UNDF | hmf.N_EXT, 0, 0, 0),
        ])
        inds = struct.pack("<I", 2)

        le_fo = (data_fo + data_fsz) if not out_of_order else 0x10000
        le_fo = _align(le_fo)
        le = bytearray()
        cf_off = le_fo + len(le)
        le.extend(cf_blob)
        while len(le) % 8: le.append(0)
        exp_off = le_fo + len(le)
        le.extend(exp_trie)
        while len(le) % 8: le.append(0)
        sym_off = le_fo + len(le)
        le.extend(symtab)
        ind_off = le_fo + len(le)
        le.extend(inds)
        str_off = le_fo + len(le)
        le.extend(strtab)
        while len(le) % 8: le.append(0)

        extra_cmds = [
            _pack_lc_dylib(hmf.LC_LOAD_DYLIB, "/usr/lib/libSystem.B.dylib"),
            struct.pack("<IIII", hmf.LC_DYLD_CHAINED_FIXUPS, 16, cf_off, len(cf_blob)),
            struct.pack("<IIII", hmf.LC_DYLD_EXPORTS_TRIE, 16, exp_off, len(exp_trie)),
            struct.pack("<IIIIII", hmf.LC_SYMTAB, 24, sym_off, 3, str_off, len(strtab)),
            struct.pack(
                "<II18I",
                hmf.LC_DYSYMTAB,
                80,
                0,
                1,
                1 if not out_of_order else 0,  # stale iextdef=0 when out_of_order
                1,
                2 if not out_of_order else 1,  # stale iundef=1 when out_of_order
                1,
                0, 0, 0, 0, 0, 0, ind_off, 1, 0, 0, 0, 0,
            ),
        ]

        segs = [
            (
                "__TEXT", text_vm, 0x4000, 0x0, 0x4000, 5, 5,
                [
                    ("__text", text_sec_vm, len(code), 0x1000, 2, hmf.S_ATTR_PURE_INSTRUCTIONS | hmf.S_ATTR_SOME_INSTRUCTIONS, 0, 0),
                    ("__cstring", cstr_vm, 8, 0x1200, 0, 0x2, 0, 0),
                    ("__objc_methname", methname_vm, 8, 0x1280, 0, 0x2, 0, 0),
                    ("__objc_methtype", methtype_vm, 8, 0x1300, 0, 0x2, 0, 0),
                    ("__objc_methlist", methlist_vm, len(ml), 0x1380, 2, 0, 0, 0),
                    ("__unwind_info", unwind_vm, len(unwind), 0x1400, 2, 0, 0, 0),
                ],
                bytes(text_buf),
            ),
            (
                "__DATA_CONST", dc_vm, dc_vsz, dc_fo, dc_fsz, 3, 1,
                [
                    ("__got", got_vm, 16, dc_fo + 0x100, 3, hmf.S_NON_LAZY_SYMBOL_POINTERS, 0, 0),
                    ("__objc_selrefs", selrefs_vm, 8, dc_fo + 0x200, 3, 0x10000005, 0, 0),
                    ("__objc_imageinfo", imginfo_vm, 8, dc_fo + 0x240, 2, 0, 0, 0),
                ],
                bytes(dc_buf),
            ),
            (
                "__AUTH", auth_vm, auth_vsz, auth_fo, auth_fsz, 3, 3,
                [("__data", auth_ptr_vm, 16, auth_fo + 0x100, 3, 0, 0, 0)],
                bytes(auth_buf),
            ),
            (
                "__DATA", data_vm, data_vsz, data_fo, data_fsz, 3, 3,
                [("__data", data_ptr_vm, 8, data_fo + 0x100, 3, 0, 0, 0)],
                bytes(data_buf),
            ),
        ]
        return _assemble_standalone_macho(
            filetype=hmf.MH_BUNDLE,
            flags=hmf.MH_TWOLEVEL,
            segs_spec=segs,
            extra_cmds=extra_cmds,
            linkedit_bytes=bytes(le),
            linkedit_fo_override=le_fo,
            linkedit_vm_override=(max(s[1] + s[2] for s in segs) + PAGE_SIZE - 1) & ~(PAGE_SIZE - 1),
            codesign=not out_of_order,
            tmp_dir=self.tmp,
        )

    def test_audit_valid_macho_passes(self) -> None:
        raw = self._build_valid_standalone(out_of_order=False)
        p = self.tmp / "valid.bundle"
        p.write_bytes(raw)
        rep = hmf.audit_macho(p)
        self.assertTrue(rep["ok"], f"unexpected audit issues: {rep['issues']}")
        self.assertEqual(rep["issues"], [])
        self.assertTrue(rep["has_chained_fixups"])
        self.assertTrue(rep["has_code_signature"])

    def test_audit_detects_dsc_and_layout_issues(self) -> None:
        raw = bytearray(self._build_valid_standalone(out_of_order=True))
        # Also set MH_DYLIB_IN_CACHE, OOB BL in __text, 0xc000000f methlist, and 0x08 in __objc_imageinfo
        flags = struct.unpack_from("<I", raw, 24)[0]
        struct.pack_into("<I", raw, 24, flags | hmf.MH_DYLIB_IN_CACHE)
        # Put an OOB BL inside __text (at 0x1000) targeting 0x100000
        struct.pack_into("<I", raw, 0x1000, _encode_b_or_bl(True, 0x1000, 0x100000))
        # Mark methlist as 0xc000000f
        struct.pack_into("<I", raw, 0x1380, 0xC000000F)
        # Set OptimizedByDyld (0x08) in __objc_imageinfo at __DATA_CONST (fo 0x4000) + 0x240
        struct.pack_into("<I", raw, 0x4244, 0x59)

        p = self.tmp / "bad.dylib"
        p.write_bytes(bytes(raw))
        rep = hmf.audit_macho(p)
        self.assertFalse(rep["ok"])
        joined = "\n".join(rep["issues"])
        self.assertIn("MH_DYLIB_IN_CACHE", joined)
        self.assertIn("not 0x4000-aligned", joined)
        self.assertIn("out of order", joined)
        self.assertIn("LC_DYSYMTAB", joined)
        self.assertIn("LC_CODE_SIGNATURE", joined)
        self.assertIn("outside __TEXT", joined)
        self.assertIn("0x40000000", joined)
        self.assertIn("OptimizedByDyld", joined)

    def test_audit_handles_truncated_and_non_macho(self) -> None:
        tiny = self.tmp / "tiny"
        tiny.write_bytes(b"\x00\x01")
        self.assertFalse(hmf.audit_macho(tiny)["ok"])
        not_macho = self.tmp / "text"
        not_macho.write_bytes(b"hello world!" * 8)
        rep = hmf.audit_macho(not_macho)
        self.assertFalse(rep["ok"])
        self.assertIn("unsupported magic", rep["issues"][0])

    def test_audit_tree_ignores_symlinks_and_non_macho(self) -> None:
        tree = self.tmp / "tree"
        (tree / "sub").mkdir(parents=True)
        good_p = tree / "good.dylib"
        bad_p = tree / "sub" / "bad.dylib"
        good_p.write_bytes(self._build_valid_standalone(out_of_order=False))
        bad_p.write_bytes(self._build_valid_standalone(out_of_order=True))
        (tree / "notes.txt").write_text("not macho")
        os.symlink(bad_p, tree / "symlink_bad.dylib")

        results = hmf.audit_tree(tree)
        self.assertEqual(len(results), 2)
        by_name = {Path(r["path"]).name: r for r in results}
        self.assertTrue(by_name["good.dylib"]["ok"])
        self.assertFalse(by_name["bad.dylib"]["ok"])

        with self.assertRaises(hmf.HybridMachOError):
            hmf.audit_tree(self.tmp / "missing_dir")

    def test_fix_macho_segment_layout_reorders_aligns_and_relocates(self) -> None:
        bad_raw = self._build_valid_standalone(out_of_order=True)
        in_p = self.tmp / "disordered.bundle"
        out_p = self.tmp / "fixed.bundle"
        in_p.write_bytes(bad_raw)

        rep = hmf.fix_macho_segment_layout(in_p, out_p, codesign=True, identifier="com.apple.test.fixed")
        self.assertTrue(rep["ok"], f"fix failed: {rep}")
        seg_names = [s["name"] for s in rep["segments"]]
        self.assertEqual(seg_names, ["__TEXT", "__DATA_CONST", "__AUTH", "__DATA", "__LINKEDIT"])

        fixed_bytes = out_p.read_bytes()
        m = hmf._parse_macho(fixed_bytes)
        for seg in m.segments:
            self.assertEqual(seg.vmaddr % PAGE_SIZE, 0)
            self.assertEqual(seg.vmsize % PAGE_SIZE, 0)
            self.assertEqual(seg.fileoff % PAGE_SIZE, 0)

        # Verify __DATA relocated to after __AUTH (0xC000) and ADRP+LDR in __text points to relocated __objc_selrefs
        data_seg = m.segment("__DATA")
        dc_seg = m.segment("__DATA_CONST")
        auth_seg = m.segment("__AUTH")
        self.assertIsNotNone(data_seg)
        self.assertEqual(dc_seg.vmaddr, 0x4000)
        self.assertEqual(auth_seg.vmaddr, 0xC000)
        self.assertEqual(data_seg.vmaddr, 0x10000)

        # Check ADRP+LDR at __text+8 resolves to new __objc_selrefs VA
        text_sec = m.section("__TEXT", "__text")
        selrefs_sec = m.section("__DATA_CONST", "__objc_selrefs")
        w_adrp, w_ldr = struct.unpack_from("<II", fixed_bytes, text_sec.offset + 8)
        dec = hmf._decode_adrp(w_adrp, text_sec.addr + 8)
        self.assertIsNotNone(dec)
        rd, page = dec
        self.assertEqual(rd, 1)
        cons = hmf._parse_adrp_consumer(w_ldr, rd)
        self.assertIsNotNone(cons)
        self.assertEqual(page + cons[2], selrefs_sec.addr)

        # Check small methlist relative offsets point to exact moved selref, methtype, imp
        ml_sec = m.section("__TEXT", "__objc_methlist")
        methtype_sec = m.section("__TEXT", "__objc_methtype")
        n0, t0, i0, n1, t1, i1 = struct.unpack_from("<iiiiii", fixed_bytes, ml_sec.offset + 8)
        e0_va = ml_sec.addr + 8
        e1_va = ml_sec.addr + 20
        self.assertEqual(e0_va + n0, selrefs_sec.addr)
        self.assertEqual(e0_va + 4 + t0, methtype_sec.addr)
        self.assertEqual(e0_va + 8 + i0, text_sec.addr)
        self.assertEqual(e1_va + n1, selrefs_sec.addr)
        self.assertEqual(i1, 0)

        # Check __unwind_info personality relocated
        unw_sec = m.section("__TEXT", "__unwind_info")
        pers_rel = struct.unpack_from("<I", fixed_bytes, unw_sec.offset + 0x1C)[0]
        self.assertEqual(pers_rel, text_sec.addr + 0x10)

        # Check chained fixups round-trip (auth_rebase, auth_bind24, rebase target into relocated __AUTH!)
        _, _, imps, sites = hmf._decode_chained_fixups(fixed_bytes, m)
        self.assertEqual(len(imps), 1)
        self.assertEqual(imps[0].name, "_ext_sym")
        by_slot = {(s.seg_index, s.seg_offset): s for s in sites}
        auth_idx = next(i for i, seg in enumerate(m.segments) if seg.segname == "__AUTH")
        data_idx = next(i for i, seg in enumerate(m.segments) if seg.segname == "__DATA")
        auth_data_sec = m.section("__AUTH", "__data")
        s_ar = by_slot[(auth_idx, auth_data_sec.addr - auth_seg.vmaddr)]
        self.assertFalse(s_ar.bind)
        self.assertTrue(s_ar.auth)
        self.assertEqual(s_ar.diversity, 0x1111)
        s_ab = by_slot[(auth_idx, auth_data_sec.addr + 8 - auth_seg.vmaddr)]
        self.assertTrue(s_ab.bind)
        self.assertTrue(s_ab.auth)
        self.assertEqual(s_ab.diversity, 0x2222)
        d_sec = m.section("__DATA", "__data")
        s_dr = by_slot[(data_idx, d_sec.addr - data_seg.vmaddr)]
        self.assertFalse(s_dr.bind)
        self.assertEqual(s_dr.target_offset, auth_data_sec.addr)

        # Check exports trie & DYSYMTAB
        exp_cmd = next(c for c in m.commands if c.cmd == hmf.LC_DYLD_EXPORTS_TRIE)
        eo, es = struct.unpack_from("<II", exp_cmd.raw, 8)
        exps = hmf._parse_exports_trie(fixed_bytes[eo:eo + es], 0)
        self.assertEqual(exps["_local_fn"][2], text_sec.addr)
        self.assertEqual(exps["_stub_sym"][2], text_sec.addr + 4)

        if shutil.which("codesign"):
            cs = subprocess.run(["codesign", "-v", str(out_p)], capture_output=True, text=True)
            self.assertEqual(cs.returncode, 0, cs.stderr)

        # Idempotent re-fix on already fixed binary
        out2 = self.tmp / "fixed2.bundle"
        rep2 = hmf.fix_macho_segment_layout(out_p, out2, codesign=True)
        self.assertTrue(rep2["ok"])
        self.assertEqual([s["name"] for s in rep2["segments"]], seg_names)

    def test_fix_layout_preserves_pagezero_and_fails_closed(self) -> None:
        # 1) __PAGEZERO preservation on MH_EXECUTE
        pz_seg = ("__PAGEZERO", 0x0, 0x100000000, 0, 0, 0, 0, [], b"")
        text_buf = bytearray(0x4000)
        text_buf[0x1000:0x1004] = struct.pack("<I", 0xD65F03C0)
        data_buf = bytearray(0x4000)
        struct.pack_into("<Q", data_buf, 0x100, _encode_userland24_rebase(0x1000))
        cf_blob = _build_chained_fixups_blob([(0, {}), (0x100000000, {}), (0x100004000, {0: 0x100}), (0x100008000, {})], [])
        raw_exe = _assemble_standalone_macho(
            filetype=hmf.MH_EXECUTE,
            flags=hmf.MH_TWOLEVEL,
            segs_spec=[
                pz_seg,
                ("__TEXT", 0x100000000, 0x4000, 0x0, 0x4000, 5, 5,
                 [("__text", 0x100001000, 4, 0x1000, 2, hmf.S_ATTR_PURE_INSTRUCTIONS, 0, 0)], bytes(text_buf)),
                ("__DATA", 0x100004000, 0x4000, 0x4000, 0x4000, 3, 3,
                 [("__data", 0x100004100, 8, 0x4100, 3, 0, 0, 0)], bytes(data_buf)),
            ],
            extra_cmds=[struct.pack("<IIII", hmf.LC_DYLD_CHAINED_FIXUPS, 16, 0x8000, len(cf_blob))],
            linkedit_bytes=cf_blob,
            linkedit_fo_override=0x8000,
            linkedit_vm_override=0x100008000,
            codesign=False,
        )
        rep = hmf.fix_macho_segment_layout(raw_exe, self.tmp / "exe.fixed", codesign=False)
        self.assertTrue(rep["ok"])
        self.assertEqual(rep["segments"][0]["name"], "__PAGEZERO")
        self.assertEqual(rep["segments"][0]["vmsize"], 0x100000000)

        # 2) Reject MH_DYLIB_IN_CACHE
        bad_flag = bytearray(raw_exe)
        struct.pack_into("<I", bad_flag, 24, hmf.MH_DYLIB_IN_CACHE)
        with self.assertRaisesRegex(hmf.HybridMachOError, "MH_DYLIB_IN_CACHE"):
            hmf.fix_macho_segment_layout(bytes(bad_flag), codesign=False)

        # 3) Reject missing LC_DYLD_CHAINED_FIXUPS
        no_cf = self._build_valid_standalone(out_of_order=False)
        m_ncf = hmf._parse_macho(no_cf)
        # Replace LC_DYLD_CHAINED_FIXUPS cmd id with LC_UUID so parser doesn't see chained fixups
        mut = bytearray(no_cf)
        pos = 32
        for lc in m_ncf.commands:
            if lc.cmd == hmf.LC_DYLD_CHAINED_FIXUPS:
                struct.pack_into("<I", mut, pos, hmf.LC_UUID)
            pos += len(lc.raw)
        with self.assertRaisesRegex(hmf.HybridMachOError, "lacks LC_DYLD_CHAINED_FIXUPS"):
            hmf.fix_macho_segment_layout(bytes(mut), codesign=False)

    def test_fix_layout_rejects_split_4k_adrp_after_relocation(self) -> None:
        # Two consumers of one ADRP: one at offset 0x010 (stays on 4K page + 0), one at 0xFF0
        # Wait: when __DATA has vmsize unaligned 0x5000 vs next segment shifted by 0x1000:
        # If one consumer targets __DATA+0x100 and another targets __DATA+0x1100? No, those stay in same relative offset within __DATA!
        # Instead, a single ADRP in __TEXT reaching two segments whose relative distance changes across 4K pages:
        # e.g. __DATA_CONST at 0x5000 (end=0x6000) and __DATA at 0x5F00? Wait, __DATA moves to 16K boundary, so page alignment changes!
        # Place consumer 0 at __DATA_CONST+0xF00 (page +0) and consumer 1 at __AUTH+0x000 (initially on same 4K page 0x5000 in 4K-unaligned input, pushed to 0x8000 after 16K align!)
        text_buf = bytearray(0x4000)
        # Conditional branch keeps both consumers reachable from one ADRP X8
        insns = [
            _encode_adrp(8, 0x1000, 0x5000),
            0xB4000040,                         # cbz x0, +8
            _encode_add(8, 8, 0xF00),           # tgt 0x5F00 (__DATA_CONST + 0xF00)
            0xD65F03C0,                         # ret
            _encode_add(8, 8, 0xFF0),           # tgt 0x5FF0 (__AUTH + 0x000 when __AUTH starts at 0x5FF0!)
            0xD65F03C0,
        ]
        text_buf[0x1000:0x1000 + len(insns) * 4] = b"".join(struct.pack("<I", w) for w in insns)
        dc_buf = bytearray(0x1000)
        auth_buf = bytearray(0x1000)
        cf_blob = _build_chained_fixups_blob([(0, {}), (0x5000, {}), (0x5FF0, {}), (0x8000, {})], [])
        raw = _assemble_standalone_macho(
            filetype=hmf.MH_BUNDLE,
            flags=hmf.MH_TWOLEVEL,
            segs_spec=[
                ("__TEXT", 0x0, 0x4000, 0x0, 0x4000, 5, 5,
                 [("__text", 0x1000, len(insns) * 4, 0x1000, 2, hmf.S_ATTR_PURE_INSTRUCTIONS, 0, 0)], bytes(text_buf)),
                ("__DATA_CONST", 0x5000, 0xFF0, 0x4000, 0xFF0, 3, 1, [], bytes(dc_buf)),
                ("__AUTH", 0x5FF0, 0x1000, 0x4FF0, 0x1000, 3, 3, [], bytes(auth_buf)),
            ],
            extra_cmds=[struct.pack("<IIII", hmf.LC_DYLD_CHAINED_FIXUPS, 16, 0x8000, len(cf_blob))],
            linkedit_bytes=cf_blob,
            linkedit_fo_override=0x8000,
            linkedit_vm_override=0x8000,
            codesign=False,
        )
        with self.assertRaisesRegex(hmf.HybridMachOError, "span multiple 4 KiB pages"):
            hmf.fix_macho_segment_layout(raw, codesign=False)

    def test_reconstruct_dsc_macho_synthetic_cache(self) -> None:
        dsc_dir = self.tmp / "dsc"
        dsc_dir.mkdir()
        meta = _build_synthetic_dsc(dsc_dir)
        out_p = self.tmp / "TargetPlugin.fixed"

        rep = hmf.reconstruct_dsc_macho(
            dsc_dir,
            "/System/Library/Extensions/TargetPlugin",
            out_p,
            codesign=True,
        )
        self.assertTrue(rep["ok"], f"reconstruct failed: {rep}")
        self.assertEqual(rep["source_image"], "/System/Library/Extensions/TargetPlugin")
        self.assertEqual(rep["stats"]["oob_branches_patched"], 1)
        self.assertEqual(rep["stats"]["oob_stubs_created"], 1)
        self.assertEqual(rep["stats"]["auth_stubs_retargeted"], 1)
        self.assertEqual(rep["stats"]["objc_stubs_retargeted"], 1)
        self.assertEqual(rep["stats"]["methlist_entries_converted"], 2)
        self.assertEqual(rep["stats"]["extra_selrefs"], 2)  # "helloWorld:" + "extraSelector:" added to __objc_selrefs!
        self.assertGreaterEqual(rep["stats"]["external_adrp_relocated"], 2)

        fixed = out_p.read_bytes()
        m = hmf._parse_macho(fixed)
        # Canonical segment order with __DATA moved after __AUTH_CONST
        self.assertEqual([s.segname for s in m.segments], ["__TEXT", "__DATA_CONST", "__AUTH_CONST", "__DATA", "__LINKEDIT"])
        self.assertEqual(m.flags & hmf.MH_DYLIB_IN_CACHE, 0)

        # __objc_imageinfo bits 0x09 cleared (0x59 -> 0x50)
        imginfo = m.section("__DATA_CONST", "__objc_imageinfo")
        self.assertIsNotNone(imginfo)
        _v, img_flags = struct.unpack_from("<II", fixed, imginfo.offset)
        self.assertEqual(img_flags, 0x50)

        # 0xc000000f converted to 0x8000000c pointing into __objc_selrefs (2 selrefs: "init" and "helloWorld:")
        selrefs = m.section("__DATA_CONST", "__objc_selrefs")
        ml = m.section("__TEXT", "__objc_methlist")
        ef, cnt = struct.unpack_from("<II", fixed, ml.offset)
        self.assertEqual(ef, 0x8000000C)
        self.assertEqual(cnt, 2)
        self.assertEqual(selrefs.size, 24)  # "init", "helloWorld:", plus "extraSelector:" from ADRP+ADD!

        # Verify external selector ADRP+ADD at __text+4 was rewritten to ADRP+LDR X1, [X1, ...] targeting "extraSelector:" selref
        text_sec = m.section("__TEXT", "__text")
        w_bl, w_s_adrp, w_s_ldr = struct.unpack_from("<3I", fixed, text_sec.offset)
        # BL at +0 targets __TEXT.__stubs
        stubs_sec = m.section("__TEXT", "__stubs")
        self.assertIsNotNone(stubs_sec)
        imm26 = w_bl & 0x03FFFFFF
        if imm26 & 0x02000000:
            imm26 -= 0x04000000
        self.assertEqual(text_sec.addr + imm26 * 4, stubs_sec.addr)
        # ADRP+LDR selector load
        dec_sel = hmf._decode_adrp(w_s_adrp, text_sec.addr + 4)
        self.assertIsNotNone(dec_sel)
        cons_sel = hmf._parse_adrp_consumer(w_s_ldr, 1)
        self.assertIsNotNone(cons_sel)
        self.assertEqual(cons_sel[0], "MEM")
        self.assertGreaterEqual(dec_sel[1] + cons_sel[2], selrefs.addr)
        self.assertLess(dec_sel[1] + cons_sel[2], selrefs.addr + selrefs.size)

        # Chained fixups bind _foo_func, _foo_global, _objc_msgSend cleanly
        _, _, imps, sites = hmf._decode_chained_fixups(fixed, m)
        imp_names = {imp.name for imp in imps}
        self.assertTrue({"_foo_func", "_foo_global", "_objc_msgSend"}.issubset(imp_names))

        if shutil.which("codesign"):
            cs = subprocess.run(["codesign", "-v", str(out_p)], capture_output=True, text=True)
            self.assertEqual(cs.returncode, 0, cs.stderr)

    def test_reconstruct_dsc_macho_fail_closed_and_atomic(self) -> None:
        dsc_dir = self.tmp / "dsc_fc"
        dsc_dir.mkdir()
        _build_synthetic_dsc(dsc_dir)
        out_p = self.tmp / "never_created.fixed"

        # Missing image -> fail closed and leave no output
        with self.assertRaisesRegex(hmf.HybridMachOError, "image not found in DSC"):
            hmf.reconstruct_dsc_macho(dsc_dir, "/System/Library/Missing", out_p)
        self.assertFalse(out_p.exists())

        # Unclassified external slide_info5 pointer -> fail closed and leave no output
        # Corrupt __DATA_CONST.__got[0] target VA to an unexported DSC VA inside libFoo RW (0x18003C100)
        main_p = dsc_dir / "dyld_shared_cache_arm64e"
        raw_main = bytearray(main_p.read_bytes())
        unexp_q = _encode_slide5_ptr(0x180000000, 0x18003C100, next_words=(0x200 - 0x108) // 8)
        # Target __got[1] is at main offset 0x14108
        struct.pack_into("<Q", raw_main, 0x14108, unexp_q)
        main_p.write_bytes(bytes(raw_main))

        with self.assertRaisesRegex(hmf.HybridMachOError, "unclassified external slide_info5"):
            hmf.reconstruct_dsc_macho(dsc_dir, "TargetPlugin", out_p, codesign=False)
        self.assertFalse(out_p.exists())

    def test_cli_main_audit_fix_and_reconstruct(self) -> None:
        dsc_dir = self.tmp / "dsc_cli"
        dsc_dir.mkdir()
        _build_synthetic_dsc(dsc_dir)
        fixed_p = self.tmp / "cli.fixed"

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = hmf._main(["reconstruct-dsc", "--dsc-dir", str(dsc_dir), "--image", "TargetPlugin", "--output", str(fixed_p), "--no-codesign"])
        self.assertEqual(rc, 0)
        self.assertTrue(fixed_p.is_file())
        parsed = json.loads(buf.getvalue())
        self.assertTrue(parsed["ok"])
        self.assertEqual(parsed["stats"]["oob_branches_patched"], 1)

        # Re-audit without codesign expects LC_CODE_SIGNATURE warning -> exit 1; with fix-layout + codesign -> exit 0
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(hmf._main(["audit", str(fixed_p)]), 1)
        fixed_signed = self.tmp / "cli.signed"
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(hmf._main(["fix-layout", str(fixed_p), str(fixed_signed)]), 0)
        buf_aud = io.StringIO()
        with contextlib.redirect_stdout(buf_aud):
            self.assertEqual(hmf._main(["audit", str(fixed_signed)]), 0)
        self.assertTrue(json.loads(buf_aud.getvalue())["ok"])

        # Bad target -> exit 1 with JSON error
        buf_err = io.StringIO()
        with contextlib.redirect_stdout(buf_err):
            self.assertEqual(hmf._main(["audit", str(self.tmp / "does_not_exist")]), 1)
        err_json = json.loads(buf_err.getvalue())
        self.assertFalse(err_json["ok"])
        self.assertIn("does not exist", err_json["error"])

    def test_trace_adrp_consumers_follows_mov_register_aliases(self) -> None:
        # adrp x20, 0x498000; ldrsw x9, [x20, #0x3e8]; mov x9, x20; mov x26, x9;
        # ldrsw x21, [x9, #0x3e8]; bl +0x20; ldrsw x8, [x9, #0x3e8]; ldrsw x8, [x26, #0x3e8]; ret
        text_va = 0x1000
        insns = [
            hmf._encode_adrp(20, text_va, 0x498000),
            0xB983EA89,  # ldrsw x9, [x20, #0x3e8]
            0xAA1403E9,  # mov x9, x20
            0xAA0903FA,  # mov x26, x9
            0xB983E935,  # ldrsw x21, [x9, #0x3e8]
            0x94000008,  # bl +0x20 (clobbers caller-saved x9, preserves callee-saved x20/x26)
            0xB983E928,  # ldrsw x8, [x9, #0x3e8] (should NOT match after bl)
            0xB983EB48,  # ldrsw x8, [x26, #0x3e8] (MUST match)
            0xD65F03C0,  # ret
        ]
        buf = struct.pack(f"<{len(insns)}I", *insns)
        rd, page, cons = hmf._trace_adrp_consumers(
            buf, 0, len(buf), text_va, 0, local_seg_for_va=lambda va: "__DATA" if 0x498000 <= va < 0x49C000 else None
        )
        self.assertEqual(rd, 20)
        self.assertEqual(page, 0x498000)
        self.assertEqual([c.insn_off for c in cons], [4, 16, 28])
        self.assertTrue(all(c.target_va == 0x4983E8 for c in cons))

    def test_agx_hybrid27_abi_patches_semantic_and_non_agx_noop(self) -> None:
        # Non-AGX binary is a no-op
        self.assertEqual(hmf._apply_agx_hybrid27_abi_patches(bytearray(0x4000), [], "/usr/lib/libfoo.dylib"), {})

        # Build minimal synthetic AGXMetalA12 layout (__TEXT 0x0..0x4000, __AUTH_CONST 0x4000..0x8000)
        buf = bytearray(0x8000)
        old_core = b"/System/Library/PrivateFrameworks/AGXCompilerCore.framework/AGXCompilerCore\x00"
        old_hash = b"/System/Library/PrivateFrameworks/AGXCompilerCore.framework/agxa_compiler_hash\x00"
        cs_off = 0x1000
        buf[cs_off : cs_off + len(old_core)] = old_core
        hash_off = cs_off + len(old_core)
        buf[hash_off : hash_off + len(old_hash)] = old_hash

        # __text at 0x200:
        # 1) storageMode pattern: ldr x10, [x26, #0x68]; ldr x9, [x26, #0xc0]; ldr x9, [x26, #0xa8]; sub x9, x9, #1; cmp x9, #9
        # 2) agxa_compiler_hash ADRP+ADD
        # 3) render pixelFormat pattern: cbz x0, +8; ldr x8, [x0]; lsr x21, x8, #36
        t_off = 0x200
        insns = [
            0xF940374A,  # ldr x10, [x26, #0x68]
            0xF9406349,  # ldr x9, [x26, #0xc0]
            0xF9405749,  # ldr x9, [x26, #0xa8]
            0xD1000529,  # sub x9, x9, #1
            0xF100253F,  # cmp x9, #9
            hmf._encode_adrp(0, t_off + 20, hash_off & ~0xFFF),
            hmf._encode_add_imm12(0, 0, hash_off & 0xFFF),
            0xB4000040,  # cbz x0, +8
            0xF9400008,  # ldr x8, [x0]
            0xD364FD15,  # lsr x21, x8, #36
        ]
        struct.pack_into(f"<{len(insns)}I", buf, t_off, *insns)

        # CFString at __AUTH_CONST 0x4000 with high chained-fixup bits preserved
        cf_off = 0x4000
        struct.pack_into("<QQQQ", buf, cf_off, 0xC0156AE100000009, 0x7C8, 0x0010_0000_0000_0000 | cs_off, len(old_core) - 1)

        text_sec = hmf.Section64("__text", "__TEXT", t_off, len(insns) * 4, t_off, 2, 0, 0, 0, 0, 0, 0)
        cs_sec = hmf.Section64("__cstring", "__TEXT", cs_off, len(old_core) + len(old_hash), cs_off, 0, 0, 0, 0, 0, 0, 0)
        cf_sec = hmf.Section64("__cfstring", "__AUTH_CONST", cf_off, 32, cf_off, 3, 0, 0, 0, 0, 0, 0)
        segs = [
            hmf.Segment64("__TEXT", 0, 0x4000, 0, 0x4000, 5, 5, 0, [text_sec, cs_sec]),
            hmf.Segment64("__AUTH_CONST", 0x4000, 0x4000, 0x4000, 0x4000, 3, 1, 0, [cf_sec]),
        ]

        stats = hmf._apply_agx_hybrid27_abi_patches(buf, segs, "/System/Library/Extensions/AGXMetalA12.bundle/AGXMetalA12")
        self.assertEqual(stats, {
            "agx_storage_mode_patched": 1,
            "agx_compiler_cfstrings_patched": 1,
            "agx_compiler_hash_xrefs_patched": 1,
            "agx_render_pf_shifts_patched": 1,
        })
        # Verify storageMode -> #0xd0 and pixelFormat -> lsr #42
        self.assertEqual(struct.unpack_from("<I", buf, t_off + 4)[0], 0xF9406B49)
        self.assertEqual(struct.unpack_from("<I", buf, t_off + 36)[0], 0xD36AFD15)
        # Verify CFString preserves high chained-fixup bits and points to AGXCompilerCoreG9G12
        new_ptr, new_len = struct.unpack_from("<QQ", buf, cf_off + 16)
        self.assertEqual(new_ptr >> 36, 0x0010_0000_0000_0000 >> 36)
        new_va = new_ptr & 0xFFFFFFFFF
        self.assertEqual(buf[new_va : new_va + new_len], b"/System/Library/PrivateFrameworks/AGXCompilerCoreG9G12.framework/AGXCompilerCoreG9G12")


if __name__ == "__main__":
    unittest.main()
