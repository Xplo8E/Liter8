#!/usr/bin/env python3
"""Semantic, fail-closed VirtualAudio telemetry-stream-usage compatibility patcher.

Root cause (24B156 /Library/Audio/Plug-Ins/HAL/VirtualAudio.plugin/VirtualAudio
running on 22H390 iPhone11,6 / d331pap):

In 24B156 VirtualAudio, Apple replaced 22H390's binary telemetry predicate with a
4-state mode helper (returning 0..3). For Speaker topologies that still enable
speaker telemetry via SpeakerSettingsFactory (`g_speaker_has_telemetry_stream == 1`,
covering product enums {87, 88, 96, 97, 100, 101} with mode=1 and {104, 105} with
mode=2):

- AggregateDevice_CommonBase.cpp:2655 requires the telemetry input stream to be ON
  when `mode == 3 || g_speaker_has_telemetry_stream == 1`.
- The PlayAndRecord/Playback/SystemSoundsAndHaptics telemetry-enable helper only
  checks `mode == 3`, omitting the `g_speaker_has_telemetry_stream == 1` fallback.

That self-contradiction leaves `mStreamIsOn[telemetryStreamIndex] == 0` and throws
`std::runtime_error: "Speaker is in device topology, but telemetry stream usage is off"`,
aborting route activation and falling back to `"VAD - NULL Output"`.

This module discovers all anchors semantically (zero hardcoded offsets), inserts a
10-instruction trampoline into zero-filled trailing padding inside executable
`__TEXT` (outside every section), and redirects the telemetry-enable check so it
matches AggregateDevice_CommonBase.cpp:2655 exactly (`mode == 3 ||
g_speaker_has_telemetry_stream == 1`) without altering ProductID, DSP tunings, or
the assertion itself.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from typing import Any

VIRTUALAUDIO_RELPATH = "Library/Audio/Plug-Ins/HAL/VirtualAudio.plugin/VirtualAudio"
ASSERT_CSTRING = b"Speaker is in device topology, but telemetry stream usage is off"

MH_MAGIC_64 = 0xFEEDFACF
CPU_TYPE_ARM64 = 0x0100000C
LC_SEGMENT_64 = 0x19
VM_PROT_READ = 0x1
VM_PROT_EXECUTE = 0x4

NOP_WORD = 0xD503201F
CMP_W0_3 = 0x71000C1F
CMP_W8_1 = 0x7100051F
CSET_W8_EQ = 0x1A9F17E8
B_NE_PLUS_8 = 0x54000041

TRAMPOLINE_WORDS = 10
TRAMPOLINE_BYTES = TRAMPOLINE_WORDS * 4
MAX_BRANCH_DISP = (1 << 25) * 4  # +/- 128 MiB signed imm26 * 4
BACKWARD_SCAN_BYTES = 0x300

_SCRIPT_DIR = Path(__file__).resolve().parent
_REPO_ROOT = _SCRIPT_DIR.parent
_TOOLS_LDID = _REPO_ROOT / "tools" / "ldid_macosx_arm64"


class VirtualAudioFixError(RuntimeError):
    """Raised when VirtualAudio validation, discovery, patching, or signing fails."""


@dataclass(frozen=True)
class MachOSection:
    segname: str
    sectname: str
    vmaddr: int
    size: int
    fileoff: int


@dataclass(frozen=True)
class MachOSegment:
    segname: str
    vmaddr: int
    vmsize: int
    fileoff: int
    filesize: int
    initprot: int
    sections: tuple[MachOSection, ...]


@dataclass(frozen=True)
class VirtualAudioAnchors:
    text_vm: int
    text_fileoff: int
    text_size: int
    text_seg_vm: int
    text_seg_fileoff: int
    text_seg_filesize: int
    text_seg_last_sect_end: int
    throw_xref_vm: int
    assert_mode_cmp_vm: int
    assert_init_bl_vm: int
    get_product_vm: int
    get_mode_vm: int
    init_settings_vm: int
    telemetry_flag_vm: int
    enable_site_vm: int
    enable_target_vm: int
    fallback_target_vm: int
    state: str  # "needs_patch" or "already_patched"
    cave_vm: int | None


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sign_extend(value: int, bits: int) -> int:
    mask = 1 << (bits - 1)
    return (value ^ mask) - mask


def _decode_b(pc: int, word: int) -> int | None:
    if (word & 0xFC000000) != 0x14000000:
        return None
    imm26 = word & 0x03FFFFFF
    return pc + _sign_extend(imm26, 26) * 4


def _decode_bl(pc: int, word: int) -> int | None:
    if (word & 0xFC000000) != 0x94000000:
        return None
    imm26 = word & 0x03FFFFFF
    return pc + _sign_extend(imm26, 26) * 4


def _decode_bcond(pc: int, word: int) -> tuple[int, int] | None:
    if (word & 0xFF000010) != 0x54000000:
        return None
    imm19 = (word >> 5) & 0x7FFFF
    cond = word & 0xF
    return cond, pc + _sign_extend(imm19, 19) * 4


def _decode_adrp(pc: int, word: int) -> tuple[int, int] | None:
    if (word & 0x9F000000) != 0x90000000:
        return None
    rd = word & 0x1F
    immlo = (word >> 29) & 0x3
    immhi = (word >> 5) & 0x7FFFF
    imm = _sign_extend((immhi << 2) | immlo, 21) << 12
    return rd, (pc & ~0xFFF) + imm


def _decode_add_imm(word: int) -> tuple[int, int, int] | None:
    if (word & 0xFFC00000) != 0x91000000:
        return None
    rd = word & 0x1F
    rn = (word >> 5) & 0x1F
    imm12 = (word >> 10) & 0xFFF
    return rd, rn, imm12


def _decode_ldr_w_uimm(word: int) -> tuple[int, int, int] | None:
    if (word & 0xFFC00000) != 0xB9400000:
        return None
    rt = word & 0x1F
    rn = (word >> 5) & 0x1F
    imm12 = (word >> 10) & 0xFFF
    return rt, rn, imm12 * 4


def _encode_b(pc: int, target: int) -> int:
    disp = target - pc
    if disp % 4 != 0 or not (-MAX_BRANCH_DISP <= disp < MAX_BRANCH_DISP):
        raise VirtualAudioFixError(f"branch out of +/-128 MiB range: {hex(pc)} -> {hex(target)}")
    return 0x14000000 | ((disp // 4) & 0x03FFFFFF)


def _encode_bl(pc: int, target: int) -> int:
    disp = target - pc
    if disp % 4 != 0 or not (-MAX_BRANCH_DISP <= disp < MAX_BRANCH_DISP):
        raise VirtualAudioFixError(f"bl out of +/-128 MiB range: {hex(pc)} -> {hex(target)}")
    return 0x94000000 | ((disp // 4) & 0x03FFFFFF)


def _encode_adrp(pc: int, target_page: int, rd: int) -> int:
    if not (0 <= rd <= 30) or (target_page & 0xFFF) != 0:
        raise VirtualAudioFixError(f"invalid ADRP target/reg: rd={rd} target={hex(target_page)}")
    page_delta = (target_page - (pc & ~0xFFF)) >> 12
    if not (-(1 << 20) <= page_delta < (1 << 20)):
        raise VirtualAudioFixError(f"ADRP out of +/-4 GiB range: {hex(pc)} -> {hex(target_page)}")
    imm21 = page_delta & 0x1FFFFF
    immlo = imm21 & 0x3
    immhi = (imm21 >> 2) & 0x7FFFF
    return 0x90000000 | (immlo << 29) | (immhi << 5) | rd


def _encode_ldr_w_uimm(rt: int, rn: int, byte_offset: int) -> int:
    if not (0 <= rt <= 30) or not (0 <= rn <= 30):
        raise VirtualAudioFixError(f"invalid LDR registers: rt={rt} rn={rn}")
    if byte_offset < 0 or (byte_offset % 4) != 0 or byte_offset >= 16384:
        raise VirtualAudioFixError(f"invalid LDR w unsigned offset: {byte_offset}")
    imm12 = byte_offset // 4
    return 0xB9400000 | (imm12 << 10) | (rn << 5) | rt


def _is_and_u32_mask(word: int) -> tuple[int, int] | None:
    """Match `and xD, xS, #0xffffffff` (immr=0, imms=31, N=1)."""
    if (word & 0xFFFFFC00) != 0x92407C00:
        return None
    return (word & 0x1F), ((word >> 5) & 0x1F)


def _is_and_clear_bit1(word: int) -> tuple[int, int] | None:
    """Match `and xD, xS, #0xfffffffffffffffd` (N=1, immr=62, imms=62)."""
    if (word & 0xFFFFFC00) != 0x927EF800:
        return None
    return (word & 0x1F), ((word >> 5) & 0x1F)


def _is_cmp_x_imm1(word: int) -> int | None:
    """Match `cmp xR, #1` (`subs xzr, xR, #1`)."""
    if (word & 0xFFFFFC1F) != 0xF100041F:
        return None
    return (word >> 5) & 0x1F


def _is_cset_w_eq(word: int) -> int | None:
    """Match `cset wD, eq` (`csinc wD, wzr, wzr, ne`)."""
    if (word & 0xFFFFFFE0) != 0x1A9F17E0:
        return None
    return word & 0x1F


def _is_cbz_w(word: int) -> tuple[int, int] | None:
    if (word & 0xFF000000) != 0x34000000:
        return None
    rt = word & 0x1F
    imm19 = (word >> 5) & 0x7FFFF
    return rt, _sign_extend(imm19, 19) * 4


def _is_and_w_reg(word: int) -> tuple[int, int, int] | None:
    if (word & 0xFFE0FC00) != 0x0A000000:
        return None
    rd = word & 0x1F
    rn = (word >> 5) & 0x1F
    rm = (word >> 16) & 0x1F
    return rd, rn, rm


def _is_tbnz_bit0(pc: int, word: int) -> tuple[int, int] | None:
    if (word & 0xFFF80000) != 0x37000000:
        return None
    rt = word & 0x1F
    imm14 = (word >> 5) & 0x3FFF
    return rt, pc + _sign_extend(imm14, 14) * 4


def _parse_macho64_segments(data: bytes) -> tuple[MachOSegment, ...]:
    if len(data) < 32:
        raise VirtualAudioFixError("file too small for thin 64-bit Mach-O header")
    magic, cputype, _cpusubtype, _filetype, ncmds, sizeofcmds, _flags, _res = struct.unpack_from(
        "<IIIIIIII", data, 0
    )
    if magic != MH_MAGIC_64:
        raise VirtualAudioFixError(
            f"expected thin MH_MAGIC_64 Mach-O (got 0x{magic:08x}; fat/non-64-bit unsupported)"
        )
    if cputype != CPU_TYPE_ARM64:
        raise VirtualAudioFixError(f"expected ARM64 Mach-O (cputype=0x{cputype:x})")
    if 32 + sizeofcmds > len(data):
        raise VirtualAudioFixError("truncated Mach-O load commands")

    segments: list[MachOSegment] = []
    off = 32
    end = 32 + sizeofcmds
    for _ in range(ncmds):
        if off + 8 > end:
            raise VirtualAudioFixError("truncated load command header")
        cmd, cmdsize = struct.unpack_from("<II", data, off)
        if cmdsize < 8 or off + cmdsize > end:
            raise VirtualAudioFixError("invalid load command size")
        if cmd == LC_SEGMENT_64:
            if cmdsize < 72:
                raise VirtualAudioFixError("truncated LC_SEGMENT_64")
            raw_seg, vmaddr, vmsize, fileoff, filesize, _maxp, initprot, nsects, _fl = struct.unpack_from(
                "<16sQQQQIIII", data, off + 8
            )
            segname = raw_seg.split(b"\x00", 1)[0].decode("ascii", "ignore")
            if fileoff + filesize > len(data):
                raise VirtualAudioFixError(f"segment {segname} exceeds file bounds")
            if 72 + nsects * 80 > cmdsize:
                raise VirtualAudioFixError(f"segment {segname} sections exceed cmdsize")
            sects: list[MachOSection] = []
            soff = off + 72
            for _ in range(nsects):
                raw_sname, raw_sseg, svm, ssz, sfo = struct.unpack_from("<16s16sQQI", data, soff)
                sname = raw_sname.split(b"\x00", 1)[0].decode("ascii", "ignore")
                sseg = raw_sseg.split(b"\x00", 1)[0].decode("ascii", "ignore")
                if ssz > 0 and sfo + ssz > len(data):
                    raise VirtualAudioFixError(f"section {sseg},{sname} exceeds file bounds")
                sects.append(MachOSection(segname=sseg, sectname=sname, vmaddr=svm, size=ssz, fileoff=sfo))
                soff += 80
            segments.append(
                MachOSegment(
                    segname=segname,
                    vmaddr=vmaddr,
                    vmsize=vmsize,
                    fileoff=fileoff,
                    filesize=filesize,
                    initprot=initprot,
                    sections=tuple(sects),
                )
            )
        off += cmdsize
    return tuple(segments)


def _find_section(segments: tuple[MachOSegment, ...], segname: str, sectname: str) -> MachOSection | None:
    for seg in segments:
        if seg.segname != segname:
            continue
        for sect in seg.sections:
            if sect.sectname == sectname:
                return sect
    return None


def _vm_to_fileoff(text_seg: MachOSegment, text_sect: MachOSection, vm: int) -> int:
    if not (text_sect.vmaddr <= vm < text_sect.vmaddr + text_sect.size):
        raise VirtualAudioFixError(f"VM {hex(vm)} outside __TEXT,__text")
    fo = text_sect.fileoff + (vm - text_sect.vmaddr)
    if fo < text_seg.fileoff or fo + 4 > text_seg.fileoff + text_seg.filesize:
        raise VirtualAudioFixError(f"file offset {hex(fo)} outside __TEXT segment")
    return fo


def _build_trampoline(
    cave_vm: int,
    init_settings_vm: int,
    telemetry_flag_vm: int,
    enable_target_vm: int,
    fallback_target_vm: int,
) -> tuple[int, ...]:
    flag_page = telemetry_flag_vm & ~0xFFF
    flag_off = telemetry_flag_vm & 0xFFF
    words = (
        CMP_W0_3,                                                  # +0x00: cmp  w0, #3
        B_NE_PLUS_8,                                               # +0x04: b.ne +0x0c
        _encode_b(cave_vm + 0x08, enable_target_vm),               # +0x08: b    enable_target
        _encode_bl(cave_vm + 0x0C, init_settings_vm),              # +0x0c: bl   initSpeakerSettings
        _encode_adrp(cave_vm + 0x10, flag_page, 8),                # +0x10: adrp x8, flag_page
        _encode_ldr_w_uimm(8, 8, flag_off),                        # +0x14: ldr  w8, [x8, #flag_off]
        CMP_W8_1,                                                  # +0x18: cmp  w8, #1
        B_NE_PLUS_8,                                               # +0x1c: b.ne +0x24
        _encode_b(cave_vm + 0x20, enable_target_vm),               # +0x20: b    enable_target
        _encode_b(cave_vm + 0x24, fallback_target_vm),             # +0x24: b    fallback_target
    )
    assert len(words) == TRAMPOLINE_WORDS
    return words


def _find_zero_cave(
    data: bytes,
    text_seg: MachOSegment,
    last_sect_end: int,
    needed_bytes: int,
) -> int:
    seg_end = text_seg.fileoff + text_seg.filesize
    if last_sect_end >= seg_end:
        raise VirtualAudioFixError("no trailing padding space available inside __TEXT")
    # Prefer a page-aligned offset when available so trampoline stays isolated from __eh_frame.
    aligned_page = (last_sect_end + 0xFFF) & ~0xFFF
    candidates: list[int] = []
    if aligned_page + needed_bytes <= seg_end:
        candidates.append(aligned_page)
    aligned_16 = (last_sect_end + 0xF) & ~0xF
    if aligned_16 != aligned_page and aligned_16 + needed_bytes <= seg_end:
        candidates.append(aligned_16)

    for fo in candidates:
        chunk = data[fo : fo + needed_bytes]
        if len(chunk) == needed_bytes and all(b == 0 for b in chunk):
            return text_seg.vmaddr + (fo - text_seg.fileoff)
    raise VirtualAudioFixError(
        f"no {needed_bytes}-byte zero-filled cave in __TEXT padding "
        f"[{hex(last_sect_end)}..{hex(seg_end)})"
    )


def _matches_enable_tail(data: bytes, text_sect: MachOSection, site_vm: int) -> tuple[int, int] | None:
    """Verify the surrounding telemetry-enable block and return (enable_vm, fallback_vm) if exact."""
    site_fo = text_sect.fileoff + (site_vm - text_sect.vmaddr)
    enable_vm = site_vm + 8
    enable_fo = site_fo + 8
    if enable_fo + 16 > text_sect.fileoff + text_sect.size:
        return None
    w_e0, w_e1, w_e2, w_e3 = struct.unpack_from("<4I", data, enable_fo)
    m0 = _is_and_u32_mask(w_e0)
    m1 = _is_and_clear_bit1(w_e1)
    m2 = _is_cmp_x_imm1(w_e2)
    m3 = _is_cset_w_eq(w_e3)
    if m0 is None or m1 is None or m2 is None or m3 is None:
        return None
    tmp_reg, _src_reg = m0
    if m1 != (tmp_reg, tmp_reg) or m2 != tmp_reg:
        return None
    flag_reg = m3
    # Confirm flag_reg is read by `cbz flag_reg, ...` at the fallback block and `x8` is scratch.
    if tmp_reg != 8:
        return None

    w_cmp, w_br = struct.unpack_from("<2I", data, site_fo)
    if w_cmp == CMP_W0_3:
        bcond = _decode_bcond(site_vm + 4, w_br)
        if bcond is None or bcond[0] != 1:  # cond == NE
            return None
        fallback_vm = bcond[1]
    else:
        return None

    if not (text_sect.vmaddr <= fallback_vm < text_sect.vmaddr + text_sect.size - 12):
        return None
    fb_fo = text_sect.fileoff + (fallback_vm - text_sect.vmaddr)
    wf0, wf1, wf2 = struct.unpack_from("<3I", data, fb_fo)
    cbz = _is_cbz_w(wf0)
    and_w = _is_and_w_reg(wf1)
    tbnz = _is_tbnz_bit0(fallback_vm + 8, wf2)
    if cbz is None or and_w is None or tbnz is None:
        return None
    if cbz[0] != flag_reg or and_w[0] != tmp_reg or tbnz != (tmp_reg, enable_vm):
        return None
    return enable_vm, fallback_vm


def _discover_anchors(data: bytes) -> VirtualAudioAnchors | None:
    segments = _parse_macho64_segments(data)
    text_seg = next((s for s in segments if s.segname == "__TEXT"), None)
    if text_seg is None:
        raise VirtualAudioFixError("missing __TEXT segment")
    if (text_seg.initprot & (VM_PROT_READ | VM_PROT_EXECUTE)) != (VM_PROT_READ | VM_PROT_EXECUTE):
        raise VirtualAudioFixError("__TEXT segment is not readable+executable")
    text_sect = _find_section(segments, "__TEXT", "__text")
    cstring_sect = _find_section(segments, "__TEXT", "__cstring")
    if text_sect is None or cstring_sect is None:
        raise VirtualAudioFixError("missing __TEXT,__text or __TEXT,__cstring section")

    last_sect_end = max(
        (s.fileoff + s.size for s in text_seg.sections if s.size > 0),
        default=text_seg.fileoff,
    )

    cstring_bytes = data[cstring_sect.fileoff : cstring_sect.fileoff + cstring_sect.size]
    needle = ASSERT_CSTRING + b"\x00"
    str_hits: list[int] = []
    pos = 0
    while True:
        idx = cstring_bytes.find(needle, pos)
        if idx < 0:
            break
        if idx == 0 or cstring_bytes[idx - 1] == 0:
            str_hits.append(cstring_sect.vmaddr + idx)
        pos = idx + 1
    if not str_hits:
        return None
    if len(str_hits) != 1:
        raise VirtualAudioFixError(
            f"expected unique telemetry assertion cstring, found {len(str_hits)}"
        )
    assert_str_vm = str_hits[0]

    # Locate unique ADRP+ADD xref to ASSERT_CSTRING in __TEXT,__text.
    xrefs: list[int] = []
    text_start_fo = text_sect.fileoff
    text_end_fo = text_sect.fileoff + text_sect.size
    for fo in range(text_start_fo, text_end_fo - 4, 4):
        pc = text_sect.vmaddr + (fo - text_start_fo)
        w0, w1 = struct.unpack_from("<2I", data, fo)
        adrp = _decode_adrp(pc, w0)
        if adrp is None:
            continue
        add = _decode_add_imm(w1)
        if add is None or add[1] != adrp[0] or add[0] != adrp[0]:
            continue
        if adrp[1] + add[2] == assert_str_vm:
            xrefs.append(pc)
    if len(xrefs) != 1:
        raise VirtualAudioFixError(
            f"expected unique xref to telemetry assertion string, found {len(xrefs)}"
        )
    throw_xref_vm = xrefs[0]

    # Scan backward from the throw site to find:
    #   (a) bl getProduct; bl getTelemetryMode; cmp w0, #3; b.eq <reqOn>
    #   (b) bl initSpeakerSettings; adrp x8, <page>; ldr w8, [x8, #off]; cmp w8, #1; cset w8, eq
    scan_start_vm = max(text_sect.vmaddr, throw_xref_vm - BACKWARD_SCAN_BYTES)
    mode_checks: list[tuple[int, int, int]] = []  # (cmp_vm, get_product_vm, get_mode_vm)
    for vm in range(scan_start_vm, throw_xref_vm - 12, 4):
        fo = _vm_to_fileoff(text_seg, text_sect, vm)
        w0, w1, w2, w3 = struct.unpack_from("<4I", data, fo)
        t_prod = _decode_bl(vm, w0)
        t_mode = _decode_bl(vm + 4, w1)
        bcond = _decode_bcond(vm + 12, w3)
        if t_prod is not None and t_mode is not None and w2 == CMP_W0_3 and bcond is not None and bcond[0] == 0:
            mode_checks.append((vm + 8, t_prod, t_mode))
    if len(mode_checks) != 1:
        raise VirtualAudioFixError(
            f"expected unique assert mode check before throw xref, found {len(mode_checks)}"
        )
    assert_mode_cmp_vm, get_product_vm, get_mode_vm = mode_checks[0]

    init_fallbacks: list[tuple[int, int, int]] = []  # (bl_vm, init_settings_vm, flag_vm)
    for vm in range(assert_mode_cmp_vm + 8, throw_xref_vm - 16, 4):
        fo = _vm_to_fileoff(text_seg, text_sect, vm)
        w0, w1, w2, w3, w4 = struct.unpack_from("<5I", data, fo)
        t_init = _decode_bl(vm, w0)
        adrp = _decode_adrp(vm + 4, w1)
        ldr = _decode_ldr_w_uimm(w2)
        if (
            t_init is not None
            and adrp is not None
            and ldr is not None
            and adrp[0] == 8
            and ldr[0] == 8
            and ldr[1] == 8
            and w3 == CMP_W8_1
            and w4 == CSET_W8_EQ
        ):
            init_fallbacks.append((vm, t_init, adrp[1] + ldr[2]))
    if len(init_fallbacks) != 1:
        raise VirtualAudioFixError(
            f"expected unique SpeakerSettingsFactory telemetry fallback before throw xref, "
            f"found {len(init_fallbacks)}"
        )
    assert_init_bl_vm, init_settings_vm, telemetry_flag_vm = init_fallbacks[0]

    # Locate the unique telemetry-enable site (clean OR already-patched).
    clean_sites: list[tuple[int, int, int]] = []
    patched_sites: list[tuple[int, int, int, int]] = []
    for fo in range(text_start_fo, text_end_fo - 20, 4):
        vm = text_sect.vmaddr + (fo - text_start_fo)
        w0, w1, w2, w3 = struct.unpack_from("<4I", data, fo)
        if _decode_bl(vm, w0) != get_product_vm or _decode_bl(vm + 4, w1) != get_mode_vm:
            continue
        site_vm = vm + 8
        match = _matches_enable_tail(data, text_sect, site_vm)
        if match is not None:
            clean_sites.append((site_vm, match[0], match[1]))
            continue
        # Check idempotent already-patched state (`b <cave>; nop`).
        cave_vm = _decode_b(site_vm, w2)
        if cave_vm is not None and w3 == NOP_WORD:
            cave_fo = text_seg.fileoff + (cave_vm - text_seg.vmaddr)
            if not (last_sect_end <= cave_fo and cave_fo + TRAMPOLINE_BYTES <= text_seg.fileoff + text_seg.filesize):
                raise VirtualAudioFixError(
                    f"site {hex(site_vm)} branches outside __TEXT padding cave ({hex(cave_vm)})"
                )
            cw = struct.unpack_from(f"<{TRAMPOLINE_WORDS}I", data, cave_fo)
            enable_vm = site_vm + 8
            fallback_vm = _decode_b(cave_vm + 0x24, cw[9])
            if fallback_vm is None:
                raise VirtualAudioFixError(f"tampered trampoline tail at {hex(cave_vm)}")
            expected = _build_trampoline(
                cave_vm, init_settings_vm, telemetry_flag_vm, enable_vm, fallback_vm
            )
            if cw != expected:
                raise VirtualAudioFixError(
                    f"partial or unexpected trampoline bytes at {hex(cave_vm)}"
                )
            # Re-verify fallback block matches telemetry-enable shape.
            fb_fo = text_sect.fileoff + (fallback_vm - text_sect.vmaddr)
            if fb_fo + 12 > text_end_fo:
                raise VirtualAudioFixError(f"invalid fallback target {hex(fallback_vm)}")
            wf0, wf1, wf2 = struct.unpack_from("<3I", data, fb_fo)
            if _is_cbz_w(wf0) is None or _is_and_w_reg(wf1) is None or _is_tbnz_bit0(fallback_vm + 8, wf2) is None:
                raise VirtualAudioFixError(f"unexpected fallback block at {hex(fallback_vm)}")
            patched_sites.append((site_vm, enable_vm, fallback_vm, cave_vm))

    total = len(clean_sites) + len(patched_sites)
    if total != 1:
        raise VirtualAudioFixError(
            f"expected unique VirtualAudio telemetry-enable site, found "
            f"{len(clean_sites)} clean and {len(patched_sites)} patched"
        )

    if clean_sites:
        site_vm, enable_vm, fallback_vm = clean_sites[0]
        return VirtualAudioAnchors(
            text_vm=text_sect.vmaddr,
            text_fileoff=text_sect.fileoff,
            text_size=text_sect.size,
            text_seg_vm=text_seg.vmaddr,
            text_seg_fileoff=text_seg.fileoff,
            text_seg_filesize=text_seg.filesize,
            text_seg_last_sect_end=last_sect_end,
            throw_xref_vm=throw_xref_vm,
            assert_mode_cmp_vm=assert_mode_cmp_vm,
            assert_init_bl_vm=assert_init_bl_vm,
            get_product_vm=get_product_vm,
            get_mode_vm=get_mode_vm,
            init_settings_vm=init_settings_vm,
            telemetry_flag_vm=telemetry_flag_vm,
            enable_site_vm=site_vm,
            enable_target_vm=enable_vm,
            fallback_target_vm=fallback_vm,
            state="needs_patch",
            cave_vm=None,
        )

    site_vm, enable_vm, fallback_vm, cave_vm = patched_sites[0]
    return VirtualAudioAnchors(
        text_vm=text_sect.vmaddr,
        text_fileoff=text_sect.fileoff,
        text_size=text_sect.size,
        text_seg_vm=text_seg.vmaddr,
        text_seg_fileoff=text_seg.fileoff,
        text_seg_filesize=text_seg.filesize,
        text_seg_last_sect_end=last_sect_end,
        throw_xref_vm=throw_xref_vm,
        assert_mode_cmp_vm=assert_mode_cmp_vm,
        assert_init_bl_vm=assert_init_bl_vm,
        get_product_vm=get_product_vm,
        get_mode_vm=get_mode_vm,
        init_settings_vm=init_settings_vm,
        telemetry_flag_vm=telemetry_flag_vm,
        enable_site_vm=site_vm,
        enable_target_vm=enable_vm,
        fallback_target_vm=fallback_vm,
        state="already_patched",
        cave_vm=cave_vm,
    )


def _resolve_ldid() -> str:
    if _TOOLS_LDID.is_file():
        probe = subprocess.run([str(_TOOLS_LDID), "-v"], capture_output=True, text=True)
        if "Link Identity Editor" in (probe.stdout + probe.stderr):
            return str(_TOOLS_LDID)
    found = shutil.which("ldid")
    if found:
        probe = subprocess.run([found, "-v"], capture_output=True, text=True)
        if "Link Identity Editor" in (probe.stdout + probe.stderr):
            return found
    raise VirtualAudioFixError("no working ldid binary found to re-sign VirtualAudio")


def _read_codesign_identifier(path: Path) -> str:
    res = subprocess.run(["codesign", "-dv", str(path)], capture_output=True, text=True)
    text = res.stdout + res.stderr
    if res.returncode != 0:
        raise VirtualAudioFixError(f"codesign -dv failed on {path}: {text.strip()}")
    match = re.search(r"^Identifier=(.+)$", text, flags=re.MULTILINE)
    if not match:
        raise VirtualAudioFixError(f"could not determine signing Identifier for {path}")
    return match.group(1).strip()


def _resign_adhoc_preserve_id(target: Path, identifier: str) -> None:
    ldid = _resolve_ldid()
    sign = subprocess.run(
        [ldid, "-S", f"-I{identifier}", "-Cadhoc", str(target)],
        capture_output=True,
        text=True,
    )
    if sign.returncode != 0:
        raise VirtualAudioFixError(f"ldid failed: {(sign.stdout + sign.stderr).strip()}")
    ent = subprocess.run([ldid, "-e", str(target)], capture_output=True, text=True)
    if ent.returncode != 0 or ent.stdout.strip():
        raise VirtualAudioFixError(f"unexpected entitlements on re-signed VirtualAudio: {ent.stdout!r}")
    dv = subprocess.run(["codesign", "-dv", str(target)], capture_output=True, text=True)
    dv_text = dv.stdout + dv.stderr
    if dv.returncode != 0 or "flags=0x2(adhoc)" not in dv_text or f"Identifier={identifier}" not in dv_text:
        raise VirtualAudioFixError(f"re-signed VirtualAudio metadata check failed: {dv_text.strip()}")
    verify = subprocess.run(["codesign", "-v", str(target)], capture_output=True, text=True)
    if verify.returncode != 0:
        raise VirtualAudioFixError(
            f"codesign -v failed on re-signed VirtualAudio: {(verify.stdout + verify.stderr).strip()}"
        )


def _format_report(path: Path, data: bytes, anchors: VirtualAudioAnchors | None) -> dict[str, Any]:
    base: dict[str, Any] = {
        "path": str(path),
        "size": len(data),
        "sha256": _sha256_bytes(data),
    }
    if anchors is None:
        return {**base, "status": "not_applicable"}
    return {
        **base,
        "status": anchors.state,
        "throwXrefVm": hex(anchors.throw_xref_vm),
        "assertModeCmpVm": hex(anchors.assert_mode_cmp_vm),
        "assertInitBlVm": hex(anchors.assert_init_bl_vm),
        "getProductVm": hex(anchors.get_product_vm),
        "getModeVm": hex(anchors.get_mode_vm),
        "initSettingsVm": hex(anchors.init_settings_vm),
        "telemetryFlagVm": hex(anchors.telemetry_flag_vm),
        "enableSiteVm": hex(anchors.enable_site_vm),
        "enableTargetVm": hex(anchors.enable_target_vm),
        "fallbackTargetVm": hex(anchors.fallback_target_vm),
        "caveVm": hex(anchors.cave_vm) if anchors.cave_vm is not None else None,
    }


def _atomic_write_bytes(dst: Path, payload: bytes, mode: int = 0o755) -> None:
    if dst.is_symlink():
        raise VirtualAudioFixError(f"destination must not be a symlink: {dst}")
    dst.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{dst.name}.", dir=str(dst.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, dst)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


def audit_virtualaudio(path: Path) -> dict[str, Any]:
    target = Path(path)
    if target.is_symlink() or not target.is_file():
        raise VirtualAudioFixError(f"VirtualAudio input must be a regular non-symlink file: {target}")
    data = target.read_bytes()
    anchors = _discover_anchors(data)
    return _format_report(target, data, anchors)


def patch_virtualaudio(
    src: Path,
    dst: Path,
    *,
    check_only: bool = False,
    resign: bool = True,
    allow_not_applicable: bool = False,
) -> dict[str, Any]:
    src_path = Path(src)
    dst_path = Path(dst)
    if src_path.is_symlink() or not src_path.is_file():
        raise VirtualAudioFixError(f"VirtualAudio input must be a regular non-symlink file: {src_path}")
    if dst_path.is_symlink():
        raise VirtualAudioFixError(f"VirtualAudio output must not be a symlink: {dst_path}")

    original = src_path.read_bytes()
    anchors = _discover_anchors(original)
    if anchors is None:
        if allow_not_applicable:
            return _format_report(src_path, original, None)
        raise VirtualAudioFixError(
            f"VirtualAudio at {src_path} does not contain the 24B156 telemetry assertion"
        )

    if anchors.state == "already_patched":
        if not check_only and src_path.resolve() != dst_path.resolve():
            _atomic_write_bytes(dst_path, original, mode=0o755)
        out_path = dst_path if (not check_only and dst_path.is_file()) else src_path
        return {**_format_report(out_path, original, anchors), "checkOnly": check_only}

    # Verify original site bytes haven't changed and find an aligned zero cave.
    segments = _parse_macho64_segments(original)
    text_seg = next(s for s in segments if s.segname == "__TEXT")
    cave_vm = _find_zero_cave(original, text_seg, anchors.text_seg_last_sect_end, TRAMPOLINE_BYTES)
    cave_fo = text_seg.fileoff + (cave_vm - text_seg.vmaddr)
    site_fo = anchors.text_fileoff + (anchors.enable_site_vm - anchors.text_vm)

    trampoline = _build_trampoline(
        cave_vm,
        anchors.init_settings_vm,
        anchors.telemetry_flag_vm,
        anchors.enable_target_vm,
        anchors.fallback_target_vm,
    )
    site_branch = _encode_b(anchors.enable_site_vm, cave_vm)

    if check_only:
        return {
            **_format_report(src_path, original, anchors),
            "caveVm": hex(cave_vm),
            "checkOnly": True,
        }

    identifier = _read_codesign_identifier(src_path) if resign else ""

    buf = bytearray(original)
    struct.pack_into(f"<{TRAMPOLINE_WORDS}I", buf, cave_fo, *trampoline)
    struct.pack_into("<2I", buf, site_fo, site_branch, NOP_WORD)
    patched_bytes = bytes(buf)

    # Re-resolve from the patched bytes before publishing to guarantee idempotency.
    verify_anchors = _discover_anchors(patched_bytes)
    if verify_anchors is None or verify_anchors.state != "already_patched" or verify_anchors.cave_vm != cave_vm:
        raise VirtualAudioFixError("post-patch semantic verification failed")

    dst_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{dst_path.name}.", dir=str(dst_path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(patched_bytes)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp_path, 0o755)
        if resign:
            _resign_adhoc_preserve_id(tmp_path, identifier)
        final_bytes = tmp_path.read_bytes()
        os.replace(tmp_path, dst_path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise

    return {
        **_format_report(dst_path, final_bytes, verify_anchors),
        "status": "patched",
        "priorSha256": _sha256_bytes(original),
        "resigned": resign,
        "identifier": identifier if resign else None,
        "checkOnly": False,
    }


def _main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Semantic VirtualAudio telemetry patcher")
    sub = parser.add_subparsers(dest="command", required=True)

    p_audit = sub.add_parser("audit", help="Inspect a VirtualAudio Mach-O without modifying it")
    p_audit.add_argument("input", type=Path)

    p_patch = sub.add_parser("patch", help="Semantically patch VirtualAudio telemetry stream usage")
    p_patch.add_argument("--input", required=True, type=Path)
    p_patch.add_argument("--output", required=True, type=Path)
    p_patch.add_argument("--check", action="store_true")
    p_patch.add_argument("--no-resign", action="store_true")
    p_patch.add_argument("--allow-not-applicable", action="store_true")

    args = parser.parse_args(argv)
    try:
        if args.command == "audit":
            report = audit_virtualaudio(args.input)
        else:
            report = patch_virtualaudio(
                args.input,
                args.output,
                check_only=args.check,
                resign=not args.no_resign,
                allow_not_applicable=args.allow_not_applicable,
            )
    except VirtualAudioFixError as exc:
        print(f"[!] {exc}", file=sys.stderr)
        return 1
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(_main())
