#!/usr/bin/env python3
"""Semantic, fail-closed VirtualAudio compatibility patcher for A12 on iOS 27 (24B156).

Root causes (24B156 /Library/Audio/Plug-Ins/HAL/VirtualAudio.plugin/VirtualAudio
running on 22H390 iPhone XS / XS Max — ProductID 24 `d32`, ProductID 25 `d33`):

1. Telemetry-stream-usage self-contradiction (Round 5):
   In 24B156 VirtualAudio, Apple replaced 22H390's binary telemetry predicate with a
   4-state mode helper (returning 0..3). For Speaker topologies that still enable
   speaker telemetry via SpeakerSettingsFactory (`g_speaker_has_telemetry_stream == 1`),
   AggregateDevice_CommonBase.cpp requires the telemetry input stream to be ON when
   `mode == 3 || g_speaker_has_telemetry_stream == 1`, whereas the
   PlayAndRecord/Playback/SystemSoundsAndHaptics telemetry-enable helper only checks
   `mode == 3`. This throws
   `std::runtime_error: "Speaker is in device topology, but telemetry stream usage is off"`,
   aborting route activation and falling back to `"VAD - NULL Output"`.

   We insert a 10-instruction trampoline into zero-filled trailing padding inside
   executable `__TEXT` (outside every section) and redirect the telemetry-enable check
   so it matches `mode == 3 || g_speaker_has_telemetry_stream == 1`.

2. Deleted A12 ProductID=24, 25 entries across all 9 product-configuration factories
   (Round 6):
   24B156 VirtualAudio still maps iPhone11,2 (`0xdf28e524`) -> ProductID 24 (`"d32"`)
   and iPhone11,4/iPhone11,6 (`0x364043be`/`0x79274589`) -> ProductID 25 (`"d33"`) in
   `getProduct()` and `getBoardPrefix()`, and still includes 24, 25 in the clock-domain
   table. However, Apple dropped `ProductID = 24, 25` from all 9 product-configuration
   factories:
     (1) ProductHasFeature (in `__TEXT,__realtime`): copy `p=27` (bit0=0, legacy mask)
     (2) getDSPGraphMode: copy `p=27` (AUStrip mode=1 instead of fallback mode=3)
     (3) SpeakerSettingsFactory_Aspen: copy `p=27` (dual-speaker telemetry settings)
     (4) PlatformAttributes: copy `p=27` (avoids std::logic_error throw)
     (5) RoutingHandlersFactory: copy `p=27` (iOS routing handlers)
     (6) RoutingDatabaseFactory: copy `p=27` (`buildRDB_d42`) AND patch `buildRDB_d42`'s
         hardcoded `mov w1, #27` before `bl getBoardPrefix` via a 4-instruction cave at
         `cave_vm + 0x28` (`bl getProduct; mov w1, w0; sub x0, x29, #imm; b bl_site`) so
         `p=24` resolves `"d32"`, `p=25` resolves `"d33"`, and `p=27` stays `"d42"` while
         keeping `bl getBoardPrefix` inside `buildRDB_d42`'s own C++ EH unwind frame
     (7) DeviceSettings_Aspen TransducerDB: copy `p=26` (4-mic `'imic','smic','fmic','lmic'`,
         matching 22H390's `p=24, 25, 26`, NOT `p=27`'s 3-mic database)
     (8) ActuatorSettingsFactory_Aspen: set bits 24, 25 in the `movz xM, #0x7c00, lsl #16`
         product bitmask (`0x7c00` -> `0x7f00`, matching `p=26..30, 32..35, 46`)
     (9) DeviceSettingsFactory built-in mic policy: copy `p=27` (avoids assertion failure)

All anchors are discovered semantically (zero hardcoded offsets). Clean stock 24B156
and Round 5 telemetry-only patched 24B156 both upgrade cleanly to the exact same
Round 6 patched binary, re-running is idempotent, and any missing, duplicate, partial,
or tampered input fails closed.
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

# Unique semantic anchor strings inside 24B156 VirtualAudio (__cstring / __oslogstring).
ASSERT_CSTRING = b"Speaker is in device topology, but telemetry stream usage is off"
SPEAKER_FACTORY_CSTRING = b"SpeakerSettingsFactory_Aspen.cpp"
PLATFORM_ATTR_CSTRING = b"ProductID %u needs to be added to platform attributes"
ROUTING_HANDLERS_OSLOG = b"%25s:%-5d Product ID (%d): Could not find iOS routing handlers"
ROUTING_DB_OSLOG = b"%25s:%-5d Unknown product ID (%d): unable to return a valid iOS RoutingDatabase"
TRANSDUCER_DB_OSLOG = b"%25s:%-5d Unknown product type %u, returning Unknown Transducer Database"
ACTUATOR_FACTORY_CSTRING = b"ActuatorSettingsFactory_Aspen.cpp"
DEVICE_SETTINGS_MIC_OSLOG = (
    b'%25s:%-5d ASSERTION FAILURE: "Product: %u does not have built-in mic policy defined"'
)

# ProductID enum values shared across 22H390 and 24B156 VirtualAudio.
A12_PRODUCTS: tuple[int, int] = (24, 25)  # 24=d32 (iPhone XS), 25=d33 (iPhone XS Max)
REF_PRODUCT_XR = 26                       # n84 (iPhone XR, 4-mic TransducerDB matching d32/d33)
REF_PRODUCT_A13 = 27                      # d42 (iPhone 11 Pro)
REF_PRODUCT_A13_SIBLING = 28              # d43 (iPhone 11 Pro Max)
ACTUATOR_N104_PRODUCT = 46                # n104 (iPhone 11)

MH_MAGIC_64 = 0xFEEDFACF
CPU_TYPE_ARM64 = 0x0100000C
LC_SEGMENT_64 = 0x19
VM_PROT_READ = 0x1
VM_PROT_EXECUTE = 0x4

# Fixed ARM64 instruction encodings (little-endian 32-bit words):
NOP_WORD = 0xD503201F       # nop
PACIBSP_WORD = 0xD503237F   # pacibsp (function prologue landing pad)
CMP_W0_3 = 0x71000C1F       # subs wzr, w0, #3
CMP_W8_1 = 0x7100051F       # subs wzr, w8, #1
CSET_W8_EQ = 0x1A9F17E8     # csinc w8, wzr, wzr, ne
B_NE_PLUS_8 = 0x54000041    # b.ne .+8 (skip 1 instruction)
MOV_W0_1 = 0x52800020       # movz w0, #1
MOV_W1_0 = 0x52800001       # movz w1, #0
MOV_W1_27 = 0x52800361      # movz w1, #27 (0x1b = d42)
MOV_W1_W0 = 0x2A0003E1      # orr w1, wzr, w0 (mov w1, w0)
MOV_X0_SP = 0x910003E0      # add x0, sp, #0 (mov x0, sp)

# ActuatorSettingsFactory bitmask imm16 (shifted << 16, covering ProductIDs 16..31):
#   0x7c00 << 16 = 0x7c00_0000 -> bits 26..30 set, bits 24..25 clear (stock 24B156)
#   0x0300 << 16 = 0x0300_0000 -> bits 24, 25 (d32, d33)
#   0x7f00 << 16 = 0x7f00_0000 -> bits 24..30 set (restored A12 + stock A13/XR)
ACTUATOR_MASK_LO_CLEAN = 0x7C00
ACTUATOR_MASK_A12_BITS = 0x0300
ACTUATOR_MASK_LO_PATCHED = ACTUATOR_MASK_LO_CLEAN | ACTUATOR_MASK_A12_BITS
ACTUATOR_MASK_HI_N104_BIT = 1 << (ACTUATOR_N104_PRODUCT - 32)  # 0x4000 (bit 46 in << 32 halfword)

TRAMPOLINE_WORDS = 10
TRAMPOLINE_BYTES = TRAMPOLINE_WORDS * 4
PREFIX_CAVE_WORDS = 4
PREFIX_CAVE_BYTES = PREFIX_CAVE_WORDS * 4
TOTAL_CAVE_BYTES = TRAMPOLINE_BYTES + PREFIX_CAVE_BYTES

MAX_BRANCH_DISP = (1 << 25) * 4  # +/- 128 MiB signed imm26 * 4
BACKWARD_SCAN_BYTES = 0x300
FUNC_PROLOGUE_SCAN_BYTES = 0x4000
UNKNOWN_BLOCK_WINDOW = 0xC0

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
class JumpTableInfo:
    dispatch_vm: int
    table_vm: int
    table_fileoff: int
    base_vm: int
    index_base: int
    max_index: int
    b_hi_target_vm: int | None


@dataclass(frozen=True)
class JumpTablePatchSpec:
    name: str
    table: JumpTableInfo
    ref_product: int
    ref_rel32: int
    ref_target_vm: int
    unknown_target_vm: int | None
    old_rel32_by_product: tuple[tuple[int, int], ...]  # ((24, rel), (25, rel))
    state: str  # "needs_patch" or "already_patched"


@dataclass(frozen=True)
class ActuatorMaskSpec:
    func_vm: int
    mask_vm: int
    mask_fileoff: int
    rd: int
    clean_word: int
    patched_word: int
    state: str  # "needs_patch" or "already_patched"


@dataclass(frozen=True)
class BoardPrefixSpec:
    builder_vm: int
    get_board_prefix_vm: int
    prefix_site_vm: int
    prefix_site_fileoff: int
    sub_x0_word: int
    state: str  # "needs_patch" or "already_patched"
    prefix_cave_vm: int | None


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
    enable_old_words: tuple[int, int] | None
    telemetry_state: str  # "needs_patch" or "already_patched"
    a12_state: str        # "needs_patch" or "already_patched"
    state: str            # "needs_patch" or "already_patched"
    cave_vm: int | None
    product_has_feature_vm: int
    speaker_settings_factory_vm: int
    jump_tables: tuple[JumpTablePatchSpec, ...]
    actuator_mask: ActuatorMaskSpec
    board_prefix: BoardPrefixSpec


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sign_extend(value: int, bits: int) -> int:
    mask = 1 << (bits - 1)
    return (value ^ mask) - mask


# ---------------------------------------------------------------------------
# ARM64 instruction decoders & encoders
# ---------------------------------------------------------------------------


def _decode_b(pc: int, word: int) -> int | None:
    """Decode `b <imm26>` (000101 imm26)."""
    if (word & 0xFC000000) != 0x14000000:
        return None
    imm26 = word & 0x03FFFFFF
    return pc + _sign_extend(imm26, 26) * 4


def _decode_bl(pc: int, word: int) -> int | None:
    """Decode `bl <imm26>` (100101 imm26)."""
    if (word & 0xFC000000) != 0x94000000:
        return None
    imm26 = word & 0x03FFFFFF
    return pc + _sign_extend(imm26, 26) * 4


def _decode_bcond(pc: int, word: int) -> tuple[int, int] | None:
    """Decode `b.<cond> <imm19>` (01010100 imm19 0 cond)."""
    if (word & 0xFF000010) != 0x54000000:
        return None
    imm19 = (word >> 5) & 0x7FFFF
    cond = word & 0xF
    return cond, pc + _sign_extend(imm19, 19) * 4


def _decode_adr(pc: int, word: int) -> tuple[int, int] | None:
    """Decode `adr xD, <imm21>` (0 immlo 10000 immhi Rd)."""
    if (word & 0x9F000000) != 0x10000000:
        return None
    rd = word & 0x1F
    immlo = (word >> 29) & 0x3
    immhi = (word >> 5) & 0x7FFFF
    imm = _sign_extend((immhi << 2) | immlo, 21)
    return rd, pc + imm


def _decode_adrp(pc: int, word: int) -> tuple[int, int] | None:
    """Decode `adrp xD, <page>` (1 immlo 10000 immhi Rd)."""
    if (word & 0x9F000000) != 0x90000000:
        return None
    rd = word & 0x1F
    immlo = (word >> 29) & 0x3
    immhi = (word >> 5) & 0x7FFFF
    imm = _sign_extend((immhi << 2) | immlo, 21) << 12
    return rd, (pc & ~0xFFF) + imm


def _decode_add_imm(word: int) -> tuple[int, int, int] | None:
    """Decode unshifted `add xD, xN, #imm12` (10010001 00 imm12 Rn Rd)."""
    if (word & 0xFFC00000) != 0x91000000:
        return None
    rd = word & 0x1F
    rn = (word >> 5) & 0x1F
    imm12 = (word >> 10) & 0xFFF
    return rd, rn, imm12


def _decode_sub_w_imm(word: int) -> tuple[int, int, int] | None:
    """Decode unshifted `sub wD, wN, #imm12` (01010001 00 imm12 Rn Rd)."""
    if (word & 0xFFC00000) != 0x51000000:
        return None
    rd = word & 0x1F
    rn = (word >> 5) & 0x1F
    imm12 = (word >> 10) & 0xFFF
    return rd, rn, imm12


def _decode_sub_x_imm(word: int) -> tuple[int, int, int] | None:
    """Decode unshifted `sub xD, xN, #imm12` (11010001 00 imm12 Rn Rd)."""
    if (word & 0xFFC00000) != 0xD1000000:
        return None
    rd = word & 0x1F
    rn = (word >> 5) & 0x1F
    imm12 = (word >> 10) & 0xFFF
    return rd, rn, imm12


def _decode_ldr_w_uimm(word: int) -> tuple[int, int, int] | None:
    """Decode `ldr wT, [xN, #imm12*4]` (10111001 01 imm12 Rn Rt)."""
    if (word & 0xFFC00000) != 0xB9400000:
        return None
    rt = word & 0x1F
    rn = (word >> 5) & 0x1F
    imm12 = (word >> 10) & 0xFFF
    return rt, rn, imm12 * 4


def _decode_mov_w_reg(word: int) -> tuple[int, int] | None:
    """Decode `mov wD, wM` (`orr wD, wzr, wM`: 00101010 000 Rm 000000 11111 Rd)."""
    if (word & 0xFFE0FFE0) != 0x2A0003E0:
        return None
    rd = word & 0x1F
    rm = (word >> 16) & 0x1F
    return rd, rm


def _decode_mov_x_reg(word: int) -> tuple[int, int] | None:
    """Decode `mov xD, xM` (`orr xD, xzr, xM`: 10101010 000 Rm 000000 11111 Rd)."""
    if (word & 0xFFE0FFE0) != 0xAA0003E0:
        return None
    rd = word & 0x1F
    rm = (word >> 16) & 0x1F
    return rd, rm


def _decode_movz_w_imm(word: int) -> tuple[int, int] | None:
    """Decode `movz wD, #imm16` (hw=0: 01010010 100 imm16 Rd)."""
    if (word & 0xFFE00000) != 0x52800000:
        return None
    rd = word & 0x1F
    imm16 = (word >> 5) & 0xFFFF
    return rd, imm16


def _decode_movz_x_imm(word: int) -> tuple[int, int, int] | None:
    """Decode `movz xD, #imm16, lsl #(hw*16)` (11010010 1 hw imm16 Rd)."""
    if (word & 0xFF800000) != 0xD2800000:
        return None
    rd = word & 0x1F
    imm16 = (word >> 5) & 0xFFFF
    hw = (word >> 21) & 0x3
    return rd, imm16, hw * 16


def _decode_movk_x_imm(word: int) -> tuple[int, int, int] | None:
    """Decode `movk xD, #imm16, lsl #(hw*16)` (11110010 1 hw imm16 Rd)."""
    if (word & 0xFF800000) != 0xF2800000:
        return None
    rd = word & 0x1F
    imm16 = (word >> 5) & 0xFFFF
    hw = (word >> 21) & 0x3
    return rd, imm16, hw * 16


def _decode_lslv_x(word: int) -> tuple[int, int, int] | None:
    """Decode `lsl xD, xN, xM` (`lslv`: 10011010 110 Rm 001000 Rn Rd)."""
    if (word & 0xFFE0FC00) != 0x9AC02000:
        return None
    rd = word & 0x1F
    rn = (word >> 5) & 0x1F
    rm = (word >> 16) & 0x1F
    return rd, rn, rm


def _decode_tst_x_reg(word: int) -> tuple[int, int] | None:
    """Decode unshifted `tst xN, xM` (`ands xzr, xN, xM`: 11101010 000 Rm 000000 Rn 11111)."""
    if (word & 0xFFE0FC1F) != 0xEA00001F:
        return None
    rn = (word >> 5) & 0x1F
    rm = (word >> 16) & 0x1F
    return rn, rm


def _decode_cmp_w_imm(word: int) -> tuple[int, int] | None:
    """Decode unshifted `cmp wN, #imm12` (`subs wzr, wN, #imm12`)."""
    if (word & 0xFFC0001F) != 0x7100001F:
        return None
    rn = (word >> 5) & 0x1F
    imm12 = (word >> 10) & 0xFFF
    return rn, imm12


def _decode_cmp_x_imm(word: int) -> tuple[int, int] | None:
    """Decode unshifted `cmp xN, #imm12` (`subs xzr, xN, #imm12`)."""
    if (word & 0xFFC0001F) != 0xF100001F:
        return None
    rn = (word >> 5) & 0x1F
    imm12 = (word >> 10) & 0xFFF
    return rn, imm12


def _decode_csel_x_zr_ls(word: int) -> int | None:
    """Decode Spectre bounds clamp `csel xD, xD, xzr, ls` (cond=9, Rm=31, Rd==Rn)."""
    if (word & 0xFFFFFC00) != 0x9A9F9000:
        return None
    rd = word & 0x1F
    rn = (word >> 5) & 0x1F
    return rd if rd == rn else None


def _decode_ldrsw_x_lsl2(word: int) -> tuple[int, int, int] | None:
    """Decode `ldrsw xT, [xN, xM, lsl #2]` (10111000 101 Rm 011 1 10 Rn Rt)."""
    if (word & 0xFFE0FC00) != 0xB8A07800:
        return None
    rt = word & 0x1F
    rn = (word >> 5) & 0x1F
    rm = (word >> 16) & 0x1F
    return rt, rn, rm


def _decode_add_x_reg(word: int) -> tuple[int, int, int] | None:
    """Decode unshifted `add xD, xN, xM` (10001011 000 Rm 000000 Rn Rd)."""
    if (word & 0xFFE0FC00) != 0x8B000000:
        return None
    rd = word & 0x1F
    rn = (word >> 5) & 0x1F
    rm = (word >> 16) & 0x1F
    return rd, rn, rm


def _decode_br(word: int) -> int | None:
    """Decode `br xN` (11010110 00011111 000000 Rn 00000)."""
    if (word & 0xFFFFFC1F) != 0xD61F0000:
        return None
    return (word >> 5) & 0x1F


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


def _encode_movz_x_imm(rd: int, imm16: int, shift: int) -> int:
    if not (0 <= rd <= 30) or not (0 <= imm16 <= 0xFFFF) or shift not in (0, 16, 32, 48):
        raise VirtualAudioFixError(f"invalid MOVZ x encoding: rd={rd} imm16={hex(imm16)} shift={shift}")
    hw = shift // 16
    return 0xD2800000 | (hw << 21) | (imm16 << 5) | rd


def _encode_sub_x_imm(rd: int, rn: int, imm12: int) -> int:
    if not (0 <= rd <= 30) or not (0 <= rn <= 31) or not (0 <= imm12 <= 0xFFF):
        raise VirtualAudioFixError(f"invalid SUB x encoding: rd={rd} rn={rn} imm12={hex(imm12)}")
    return 0xD1000000 | (imm12 << 10) | (rn << 5) | rd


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


# ---------------------------------------------------------------------------
# Mach-O parsing & section/VM helpers
# ---------------------------------------------------------------------------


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


def _vm_to_fileoff(text_seg: MachOSegment, sect: MachOSection, vm: int, size: int = 4) -> int:
    if not (sect.vmaddr <= vm and vm + size <= sect.vmaddr + sect.size):
        raise VirtualAudioFixError(f"VM {hex(vm)} (+{size}) outside {sect.segname},{sect.sectname}")
    fo = sect.fileoff + (vm - sect.vmaddr)
    if fo < text_seg.fileoff or fo + size > text_seg.fileoff + text_seg.filesize:
        raise VirtualAudioFixError(f"file offset {hex(fo)} outside __TEXT segment")
    return fo


def _vm_to_exec_section(
    text_seg: MachOSegment,
    exec_sections: tuple[MachOSection, ...],
    vm: int,
    size: int = 4,
) -> tuple[MachOSection, int]:
    for sect in exec_sections:
        if sect.vmaddr <= vm and vm + size <= sect.vmaddr + sect.size:
            fo = _vm_to_fileoff(text_seg, sect, vm, size=size)
            return sect, fo
    raise VirtualAudioFixError(f"VM {hex(vm)} outside executable __TEXT sections")


def _find_unique_cstr_vm(
    data: bytes,
    sections: tuple[MachOSection, ...],
    needle: bytes,
    label: str,
    *,
    required: bool = True,
) -> int | None:
    term = needle + b"\x00"
    hits: list[int] = []
    for sect in sections:
        buf = data[sect.fileoff : sect.fileoff + sect.size]
        pos = 0
        while True:
            idx = buf.find(term, pos)
            if idx < 0:
                break
            if idx == 0 or buf[idx - 1] == 0:
                hits.append(sect.vmaddr + idx)
            pos = idx + 1
    if not hits:
        if required:
            raise VirtualAudioFixError(f"missing {label} string anchor")
        return None
    if len(hits) != 1:
        raise VirtualAudioFixError(f"expected unique {label} string anchor, found {len(hits)}")
    return hits[0]


def _scan_adrp_add_xrefs(
    data: bytes,
    text_sect: MachOSection,
    target_vms: set[int],
    max_gap_insns: int = 4,
) -> dict[int, list[int]]:
    """Single-pass scan over __TEXT,__text for `adrp xR, page; ...; add xD, xR, #off` xrefs."""
    xrefs: dict[int, list[int]] = {vm: [] for vm in target_vms}
    if not target_vms or text_sect.size < 8:
        return xrefs
    target_pages = {vm & ~0xFFF for vm in target_vms}
    n_words = text_sect.size // 4
    words = struct.unpack_from(f"<{n_words}I", data, text_sect.fileoff)
    base_vm = text_sect.vmaddr
    for i in range(n_words - 1):
        w0 = words[i]
        if (w0 & 0x9F000000) != 0x90000000:
            continue
        pc = base_vm + i * 4
        rd = w0 & 0x1F
        immlo = (w0 >> 29) & 0x3
        immhi = (w0 >> 5) & 0x7FFFF
        imm_raw = (immhi << 2) | immlo
        if imm_raw & 0x100000:
            imm_raw -= 0x200000
        page = (pc & ~0xFFF) + (imm_raw << 12)
        if page not in target_pages:
            continue
        limit = min(n_words, i + 1 + max_gap_insns)
        for j in range(i + 1, limit):
            wj = words[j]
            if (wj & 0xFFC00000) == 0x91000000:
                rn = (wj >> 5) & 0x1F
                if rn == rd:
                    tgt = page + ((wj >> 10) & 0xFFF)
                    if tgt in target_vms:
                        xrefs[tgt].append(pc)
                    if (wj & 0x1F) == rd:
                        break
            elif (wj & 0x9F000000) == 0x90000000 and (wj & 0x1F) == rd:
                break
    return xrefs


# ---------------------------------------------------------------------------
# Code-cave builders & allocator
# ---------------------------------------------------------------------------


def _build_trampoline(
    cave_vm: int,
    init_settings_vm: int,
    telemetry_flag_vm: int,
    enable_target_vm: int,
    fallback_target_vm: int,
) -> tuple[int, ...]:
    """Build 10-word telemetry-enable trampoline at `cave_vm` (`mode == 3 || flag == 1`).

    ABI: invoked from `enable_site_vm` with `w0 = getDSPGraphMode(getProduct())` and `x8`
    dead scratch (overwritten at `enable_target_vm` and `fallback_target_vm`). Calls
    `initSpeakerSettings()` only when `w0 != 3`, then reads `g_speaker_has_telemetry_stream`.
    """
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


def _build_prefix_cave(
    prefix_cave_vm: int,
    get_product_vm: int,
    sub_x0_word: int,
    bl_get_board_prefix_vm: int,
) -> tuple[int, ...]:
    """Build 4-word dynamic `getBoardPrefix` argument trampoline at `prefix_cave_vm`.

    ABI & EH safety: entered directly after `buildRDB_d42`'s base-DB constructor call,
    when no caller-saved registers are live (`x19`, `x20`, `x29`, `sp` are callee-saved
    and preserved by `getProduct()`). `getProduct()` was already initialized by
    `RoutingDatabaseFactory`, so its fast path (`ldaprb; ldr w0; retab`) cannot throw.
    Branching back to `bl getBoardPrefix` keeps the throwing `std::string` call inside
    `buildRDB_d42`'s own `__unwind_info` / `__gcc_except_tab` range.
    """
    words = (
        _encode_bl(prefix_cave_vm + 0x00, get_product_vm),          # +0x00: bl  getProduct
        MOV_W1_W0,                                                  # +0x04: mov w1, w0 (24/25/27)
        sub_x0_word,                                                # +0x08: sub x0, x29, #imm
        _encode_b(prefix_cave_vm + 0x0C, bl_get_board_prefix_vm),   # +0x0c: b   bl getBoardPrefix
    )
    assert len(words) == PREFIX_CAVE_WORDS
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
    # Prefer a page-aligned offset when available so caves stay isolated from __eh_frame.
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


# ---------------------------------------------------------------------------
# Semantic jump-table & factory discovery
# ---------------------------------------------------------------------------


def _find_enclosing_pacibsp(
    data: bytes,
    text_seg: MachOSegment,
    text_sect: MachOSection,
    vm: int,
    max_back: int = FUNC_PROLOGUE_SCAN_BYTES,
) -> int:
    start_vm = max(text_sect.vmaddr, vm - max_back)
    for cur in range(vm - 4, start_vm - 4, -4):
        fo = _vm_to_fileoff(text_seg, text_sect, cur)
        if struct.unpack_from("<I", data, fo)[0] == PACIBSP_WORD:
            return cur
    raise VirtualAudioFixError(f"could not find enclosing pacibsp prologue before {hex(vm)}")


def _find_legacy_branch_from_phf_call(
    data: bytes,
    text_seg: MachOSegment,
    text_sect: MachOSection,
    phf_bl_vm: int,
    product_has_feature_vm: int,
) -> int:
    """Resolve `<legacy_branch_vm>` from `mov w1, #0; bl ProductHasFeature; ...; cbz wR, <tgt>`."""
    fo_prev = _vm_to_fileoff(text_seg, text_sect, phf_bl_vm - 4, size=8)
    w_mov, w_bl = struct.unpack_from("<2I", data, fo_prev)
    if w_mov != MOV_W1_0 or _decode_bl(phf_bl_vm, w_bl) != product_has_feature_vm:
        raise VirtualAudioFixError(f"expected `mov w1, #0; bl ProductHasFeature` at {hex(phf_bl_vm)}")

    result_regs: set[int] = {0}
    for step in range(1, 5):
        pc = phf_bl_vm + step * 4
        if pc + 4 > text_sect.vmaddr + text_sect.size:
            break
        w = struct.unpack_from("<I", data, _vm_to_fileoff(text_seg, text_sect, pc))[0]
        cbz = _is_cbz_w(w)
        if cbz is not None and cbz[0] in result_regs:
            return pc + cbz[1]
        mov_x = _decode_mov_x_reg(w)
        if mov_x is not None and mov_x[1] in result_regs:
            result_regs.add(mov_x[0])
            continue
        mov_w = _decode_mov_w_reg(w)
        if mov_w is not None and mov_w[1] in result_regs:
            result_regs.add(mov_w[0])
            continue
        if _decode_bl(pc, w) is not None:
            result_regs.discard(0)
    raise VirtualAudioFixError(
        f"missing `cbz wR, <legacy>` after `bl ProductHasFeature` at {hex(phf_bl_vm)}"
    )


def _find_unique_phf_legacy_branch(
    data: bytes,
    text_seg: MachOSegment,
    text_sect: MachOSection,
    func_start_vm: int,
    limit_vm: int,
    product_has_feature_vm: int,
    label: str,
) -> int:
    """Find the unique `mov w1, #0; bl ProductHasFeature` inside [func_start_vm, limit_vm)."""
    calls: list[int] = []
    for vm in range(func_start_vm, limit_vm - 4, 4):
        fo = _vm_to_fileoff(text_seg, text_sect, vm, size=8)
        w0, w1 = struct.unpack_from("<2I", data, fo)
        if w0 == MOV_W1_0 and _decode_bl(vm + 4, w1) == product_has_feature_vm:
            calls.append(vm + 4)
    if len(calls) != 1:
        raise VirtualAudioFixError(
            f"{label}: expected unique `mov w1, #0; bl ProductHasFeature` in "
            f"[{hex(func_start_vm)}..{hex(limit_vm)}), found {len(calls)}"
        )
    return _find_legacy_branch_from_phf_call(
        data, text_seg, text_sect, calls[0], product_has_feature_vm
    )


def _find_jump_table_in_window(
    data: bytes,
    text_seg: MachOSegment,
    exec_sections: tuple[MachOSection, ...],
    start_vm: int,
    max_scan_bytes: int,
    label: str,
) -> JumpTableInfo:
    """Locate the unique LLVM ARM64 rel32 switch dispatch starting near `start_vm`.

    Matches:
      cmp  xIdx, #max_idx
      csel xIdx, xIdx, xzr, ls
      adrp xTbl, <tbl_page>
      add  xTbl, xTbl, #<tbl_off>
      ldrsw xIdx, [xTbl, xIdx, lsl #2]
      adr  xTbl, <base_vm>
      add  xIdx, xTbl, xIdx
      br   xIdx
    preceded within 28 bytes by `mov wIdx, wR` (index_base=0) or `sub wIdx, wR, #sub_imm`.
    """
    sect, _ = _vm_to_exec_section(text_seg, exec_sections, start_vm)
    end_vm = min(sect.vmaddr + sect.size - 24, start_vm + max_scan_bytes)
    hits: list[JumpTableInfo] = []

    for vm in range(start_vm, end_vm + 1, 4):
        if vm - 8 < sect.vmaddr:
            continue
        fo = _vm_to_fileoff(text_seg, sect, vm - 8, size=32)
        w_cmp, w_csel, w_adrp, w_add, w_ldrsw, w_adr, w_add_pc, w_br = struct.unpack_from(
            "<8I", data, fo
        )
        adrp = _decode_adrp(vm, w_adrp)
        if adrp is None:
            continue
        add_imm = _decode_add_imm(w_add)
        ldrsw = _decode_ldrsw_x_lsl2(w_ldrsw)
        adr = _decode_adr(vm + 12, w_adr)
        add_reg = _decode_add_x_reg(w_add_pc)
        br_rn = _decode_br(w_br)
        if (
            add_imm is None
            or ldrsw is None
            or adr is None
            or add_reg is None
            or br_rn is None
        ):
            continue

        tbl_reg, tbl_page = adrp
        if add_imm[0] != tbl_reg or add_imm[1] != tbl_reg:
            continue
        idx_reg = br_rn
        if ldrsw != (idx_reg, tbl_reg, idx_reg):
            continue
        if adr[0] != tbl_reg:
            continue
        if add_reg[0] != idx_reg or {add_reg[1], add_reg[2]} != {tbl_reg, idx_reg}:
            continue

        cmp_x = _decode_cmp_x_imm(w_cmp)
        csel_r = _decode_csel_x_zr_ls(w_csel)
        if cmp_x is None or cmp_x[0] != idx_reg or csel_r != idx_reg:
            continue
        max_index = cmp_x[1]

        # Resolve `index_base` and optional `b.hi` target in [vm - 28, vm - 8).
        index_base: int | None = None
        b_hi_target: int | None = None
        back_start = max(sect.vmaddr, vm - 28)
        for p_vm in range(vm - 12, back_start - 4, -4):
            pw = struct.unpack_from("<I", data, _vm_to_fileoff(text_seg, sect, p_vm))[0]
            if b_hi_target is None:
                bc = _decode_bcond(p_vm, pw)
                if bc is not None and bc[0] == 8:  # cond == HI (unsigned >)
                    b_hi_target = bc[1]
            if index_base is None:
                mv = _decode_mov_w_reg(pw)
                if mv is not None and mv[0] == idx_reg:
                    index_base = 0
                else:
                    sb = _decode_sub_w_imm(pw)
                    if sb is not None and sb[0] == idx_reg:
                        index_base = sb[2]
        if index_base is None:
            continue

        table_vm = tbl_page + add_imm[2]
        table_bytes = (max_index + 1) * 4
        if (table_vm & 3) != 0:
            raise VirtualAudioFixError(f"{label}: unaligned jump table at {hex(table_vm)}")
        # Jump tables reside inside readable __TEXT sections (__text, __realtime, __const).
        tbl_sect = next(
            (
                s
                for s in text_seg.sections
                if s.vmaddr <= table_vm and table_vm + table_bytes <= s.vmaddr + s.size
            ),
            None,
        )
        if tbl_sect is None:
            raise VirtualAudioFixError(
                f"{label}: jump table {hex(table_vm)} ({table_bytes} B) outside __TEXT sections"
            )
        table_fileoff = _vm_to_fileoff(text_seg, tbl_sect, table_vm, size=table_bytes)
        hits.append(
            JumpTableInfo(
                dispatch_vm=vm,
                table_vm=table_vm,
                table_fileoff=table_fileoff,
                base_vm=adr[1],
                index_base=index_base,
                max_index=max_index,
                b_hi_target_vm=b_hi_target,
            )
        )

    if len(hits) != 1:
        raise VirtualAudioFixError(
            f"{label}: expected unique jump-table dispatch near {hex(start_vm)}, found {len(hits)}"
        )
    return hits[0]


def _read_jt_entry(data: bytes, jt: JumpTableInfo, product_id: int, label: str) -> tuple[int, int]:
    idx = product_id - jt.index_base
    if not (0 <= idx <= jt.max_index):
        raise VirtualAudioFixError(
            f"{label}: ProductID {product_id} out of jump-table range "
            f"[{jt.index_base}..{jt.index_base + jt.max_index}]"
        )
    rel32 = struct.unpack_from("<i", data, jt.table_fileoff + idx * 4)[0]
    return rel32, jt.base_vm + rel32


def _block_reaches_xref(
    data: bytes,
    text_seg: MachOSegment,
    text_sect: MachOSection,
    start_vm: int,
    xref_vm: int,
) -> bool:
    """True if `xref_vm` is within UNKNOWN_BLOCK_WINDOW of `start_vm` with no intervening b/ret."""
    if not (start_vm <= xref_vm < start_vm + UNKNOWN_BLOCK_WINDOW):
        return False
    if start_vm < text_sect.vmaddr or xref_vm + 4 > text_sect.vmaddr + text_sect.size:
        return False
    for vm in range(start_vm, xref_vm, 4):
        w = struct.unpack_from("<I", data, _vm_to_fileoff(text_seg, text_sect, vm))[0]
        if _decode_b(vm, w) is not None or w in (0xD65F03C0, 0xD65F0FFF):
            return False
    return True


def _make_jt_patch_spec(
    data: bytes,
    name: str,
    jt: JumpTableInfo,
    *,
    text_seg: MachOSegment | None = None,
    text_sect: MachOSection | None = None,
    ref_product: int,
    equal_products: tuple[int, ...] = (),
    distinct_products: tuple[int, ...] = (),
    require_b_hi_unknown: bool = False,
    unknown_xref_vms: tuple[int, ...] = (),
) -> JumpTablePatchSpec:
    """Validate jump-table reference/unknown invariants and classify A12 patch state."""
    ref_rel32, ref_target = _read_jt_entry(data, jt, ref_product, name)

    def reaches_any_unknown(target_vm: int) -> bool:
        if text_seg is not None and text_sect is not None:
            return any(_block_reaches_xref(data, text_seg, text_sect, target_vm, x) for x in unknown_xref_vms)
        return any(target_vm <= x < target_vm + UNKNOWN_BLOCK_WINDOW for x in unknown_xref_vms)

    for eq_p in equal_products:
        _, eq_target = _read_jt_entry(data, jt, eq_p, name)
        if eq_target != ref_target:
            raise VirtualAudioFixError(
                f"{name}: expected ProductID {eq_p} ({hex(eq_target)}) to match "
                f"reference ProductID {ref_product} ({hex(ref_target)})"
            )

    for ne_p in distinct_products:
        _, ne_target = _read_jt_entry(data, jt, ne_p, name)
        if ne_target == ref_target:
            raise VirtualAudioFixError(
                f"{name}: expected ProductID {ne_p} to differ from reference ProductID {ref_product}"
            )

    if require_b_hi_unknown:
        if jt.b_hi_target_vm is None:
            raise VirtualAudioFixError(f"{name}: missing b.hi default target above jump table")
        if ref_target == jt.b_hi_target_vm:
            raise VirtualAudioFixError(
                f"{name}: reference ProductID {ref_product} unexpectedly points to default {hex(ref_target)}"
            )

    if unknown_xref_vms:
        if reaches_any_unknown(ref_target):
            raise VirtualAudioFixError(
                f"{name}: reference ProductID {ref_product} ({hex(ref_target)}) points into unknown block"
            )
        if require_b_hi_unknown and jt.b_hi_target_vm is not None:
            if not reaches_any_unknown(jt.b_hi_target_vm):
                raise VirtualAudioFixError(
                    f"{name}: b.hi target {hex(jt.b_hi_target_vm)} does not reach unknown-handler xref"
                )

    entries = [(p, *_read_jt_entry(data, jt, p, name)) for p in A12_PRODUCTS]
    targets = {tgt for _, _, tgt in entries}

    if targets == {ref_target}:
        return JumpTablePatchSpec(
            name=name,
            table=jt,
            ref_product=ref_product,
            ref_rel32=ref_rel32,
            ref_target_vm=ref_target,
            unknown_target_vm=jt.b_hi_target_vm if require_b_hi_unknown else None,
            old_rel32_by_product=tuple((p, rel) for p, rel, _ in entries),
            state="already_patched",
        )

    if len(targets) != 1:
        desc = ", ".join(f"p={p}->{hex(t)}" for p, _, t in entries)
        raise VirtualAudioFixError(
            f"{name}: inconsistent A12 jump-table entries ({desc}); refusing partial state"
        )

    cur_target = next(iter(targets))
    if require_b_hi_unknown and cur_target != jt.b_hi_target_vm:
        raise VirtualAudioFixError(
            f"{name}: expected unpatched A12 entries to point to default {hex(jt.b_hi_target_vm or 0)}, "
            f"got {hex(cur_target)}"
        )
    if unknown_xref_vms and not reaches_any_unknown(cur_target):
        raise VirtualAudioFixError(
            f"{name}: unpatched A12 target {hex(cur_target)} does not reach unknown-handler xref "
            f"{[hex(x) for x in unknown_xref_vms]}"
        )

    return JumpTablePatchSpec(
        name=name,
        table=jt,
        ref_product=ref_product,
        ref_rel32=ref_rel32,
        ref_target_vm=ref_target,
        unknown_target_vm=cur_target,
        old_rel32_by_product=tuple((p, rel) for p, rel, _ in entries),
        state="needs_patch",
    )


def _discover_board_prefix_spec(
    data: bytes,
    text_seg: MachOSegment,
    text_sect: MachOSection,
    exec_sections: tuple[MachOSection, ...],
    rdb_ref_target_vm: int,
    get_product_vm: int,
    last_sect_end: int,
) -> BoardPrefixSpec:
    """Resolve `buildRDB_d42`'s `getBoardPrefix(buf, 27)` call site and verify `getBoardPrefix`."""
    fo_case = _vm_to_fileoff(text_seg, text_sect, rdb_ref_target_vm, size=8)
    w0, w1 = struct.unpack_from("<2I", data, fo_case)
    builder_vm = _decode_bl(rdb_ref_target_vm + 4, w1)
    if w0 != MOV_X0_SP or builder_vm is None:
        raise VirtualAudioFixError(
            f"RoutingDatabaseFactory p={REF_PRODUCT_A13} case at {hex(rdb_ref_target_vm)} "
            f"does not match `mov x0, sp; bl buildRDB_d42`"
        )

    # Scan inside buildRDB_d42 prologue for either clean:
    #   sub x0, x29, #imm; mov w1, #27; bl getBoardPrefix; sub x21, x29, #imm
    # or already-patched:
    #   b <prefix_cave>; nop; bl getBoardPrefix; sub x21, x29, #imm
    clean_hits: list[tuple[int, int, int]] = []    # (site_vm, get_board_prefix_vm, sub_x0_word)
    patched_hits: list[tuple[int, int, int, int]] = []  # (site_vm, get_board_prefix_vm, sub_x0_word, cave_vm)

    scan_end = min(text_sect.vmaddr + text_sect.size - 16, builder_vm + 0x60)
    for vm in range(builder_vm, scan_end + 1, 4):
        fo = _vm_to_fileoff(text_seg, text_sect, vm, size=16)
        s0, s1, s2, s3 = struct.unpack_from("<4I", data, fo)
        bl_tgt = _decode_bl(vm + 8, s2)
        sub_after = _decode_sub_x_imm(s3)
        if bl_tgt is None or sub_after is None or sub_after[1] != 29 or sub_after[0] == 0:
            continue
        imm_slot = sub_after[2]
        expected_sub_x0 = _encode_sub_x_imm(0, 29, imm_slot)

        if s0 == expected_sub_x0 and s1 == MOV_W1_27:
            clean_hits.append((vm, bl_tgt, s0))
            continue

        cave_vm = _decode_b(vm, s0)
        if cave_vm is not None and s1 == NOP_WORD:
            cave_fo = text_seg.fileoff + (cave_vm - text_seg.vmaddr)
            if not (
                last_sect_end <= cave_fo
                and cave_fo + PREFIX_CAVE_BYTES <= text_seg.fileoff + text_seg.filesize
            ):
                raise VirtualAudioFixError(
                    f"buildRDB_d42 site {hex(vm)} branches outside __TEXT padding ({hex(cave_vm)})"
                )
            cw = struct.unpack_from(f"<{PREFIX_CAVE_WORDS}I", data, cave_fo)
            expected_cave = _build_prefix_cave(cave_vm, get_product_vm, expected_sub_x0, vm + 8)
            if cw != expected_cave:
                raise VirtualAudioFixError(
                    f"partial or unexpected buildRDB_d42 prefix cave bytes at {hex(cave_vm)}"
                )
            patched_hits.append((vm, bl_tgt, expected_sub_x0, cave_vm))

    if len(clean_hits) + len(patched_hits) != 1:
        raise VirtualAudioFixError(
            f"buildRDB_d42 ({hex(builder_vm)}): expected unique getBoardPrefix call site, "
            f"found {len(clean_hits)} clean and {len(patched_hits)} patched"
        )

    if clean_hits:
        site_vm, get_board_prefix_vm, sub_x0_word = clean_hits[0]
        state = "needs_patch"
        prefix_cave_vm: int | None = None
    else:
        site_vm, get_board_prefix_vm, sub_x0_word, prefix_cave_vm = patched_hits[0]
        state = "already_patched"

    # Independently verify `getBoardPrefix` still has distinct non-default cases for 24, 25, 27.
    bp_jt = _find_jump_table_in_window(
        data, text_seg, exec_sections, get_board_prefix_vm, 0x60, "getBoardPrefix"
    )
    if bp_jt.b_hi_target_vm is None:
        raise VirtualAudioFixError("getBoardPrefix: missing b.hi out-of-range fallback")
    bp_targets: dict[int, int] = {}
    for p in (*A12_PRODUCTS, REF_PRODUCT_A13):
        _, tgt = _read_jt_entry(data, bp_jt, p, "getBoardPrefix")
        if tgt == bp_jt.b_hi_target_vm:
            raise VirtualAudioFixError(
                f"getBoardPrefix: ProductID {p} unexpectedly maps to out-of-range default"
            )
        bp_targets[p] = tgt
    if len(set(bp_targets.values())) != 3:
        raise VirtualAudioFixError(
            f"getBoardPrefix: expected distinct board prefixes for 24/25/27, got {bp_targets}"
        )

    return BoardPrefixSpec(
        builder_vm=builder_vm,
        get_board_prefix_vm=get_board_prefix_vm,
        prefix_site_vm=site_vm,
        prefix_site_fileoff=_vm_to_fileoff(text_seg, text_sect, site_vm, size=8),
        sub_x0_word=sub_x0_word,
        state=state,
        prefix_cave_vm=prefix_cave_vm,
    )


def _discover_actuator_mask_spec(
    data: bytes,
    text_seg: MachOSegment,
    text_sect: MachOSection,
    actuator_xrefs: list[int],
    product_has_feature_vm: int,
) -> ActuatorMaskSpec:
    """Resolve `ActuatorSettingsFactory_Aspen`'s ProductID 16..47 bitmask instruction."""
    if not actuator_xrefs:
        raise VirtualAudioFixError("missing xref to ActuatorSettingsFactory_Aspen.cpp")
    earliest_xref = min(actuator_xrefs)
    func_vm = _find_enclosing_pacibsp(data, text_seg, text_sect, earliest_xref)
    legacy_vm = _find_unique_phf_legacy_branch(
        data,
        text_seg,
        text_sect,
        func_vm,
        earliest_xref,
        product_has_feature_vm,
        "ActuatorSettingsFactory",
    )

    # Confirm a range guard `cmp wR, #46` (`0x2e`) precedes the bitmask inside [legacy_vm, earliest_xref).
    range_guard_vms: list[int] = []
    mask_hits: list[tuple[int, int, int, int]] = []  # (mask_vm, rd, imm16, cur_word)
    for vm in range(legacy_vm, earliest_xref - 20, 4):
        fo = _vm_to_fileoff(text_seg, text_sect, vm, size=24)
        w0, w1, w2, w3, w4, w5 = struct.unpack_from("<6I", data, fo)
        cmp_w = _decode_cmp_w_imm(w0)
        if cmp_w is not None and cmp_w[1] == ACTUATOR_N104_PRODUCT:
            range_guard_vms.append(vm)
        # Match: mov wBit, #1; lsl xBit, xBit, xProd; movz xMask, #imm16, lsl #16;
        #        movk xMask, #imm_hi, lsl #32; tst xBit, xMask; b.eq <fallback>
        mov1 = _decode_movz_w_imm(w0)
        lsl = _decode_lslv_x(w1)
        movz = _decode_movz_x_imm(w2)
        movk = _decode_movk_x_imm(w3)
        tst = _decode_tst_x_reg(w4)
        beq = _decode_bcond(vm + 20, w5)
        if (
            mov1 is None
            or mov1[1] != 1
            or lsl is None
            or movz is None
            or movk is None
            or tst is None
            or beq is None
            or beq[0] != 0  # cond == EQ
        ):
            continue
        bit_reg = mov1[0]
        if lsl[0] != bit_reg or lsl[1] != bit_reg:
            continue
        mask_reg, imm16, shift_lo = movz
        if shift_lo != 16:
            continue
        if movk[0] != mask_reg or movk[2] != 32:
            continue
        if (movk[1] & ACTUATOR_MASK_HI_N104_BIT) == 0:
            continue
        if {tst[0], tst[1]} != {bit_reg, mask_reg}:
            continue
        mask_hits.append((vm + 8, mask_reg, imm16, w2))

    if not range_guard_vms:
        raise VirtualAudioFixError(
            f"ActuatorSettingsFactory ({hex(func_vm)}): missing cmp wR, #{ACTUATOR_N104_PRODUCT} guard"
        )
    if len(mask_hits) != 1:
        raise VirtualAudioFixError(
            f"ActuatorSettingsFactory ({hex(func_vm)}): expected unique A12/A13 bitmask, "
            f"found {len(mask_hits)}"
        )

    mask_vm, rd, imm16, cur_word = mask_hits[0]
    if not any(g < mask_vm for g in range_guard_vms):
        raise VirtualAudioFixError(
            f"ActuatorSettingsFactory ({hex(func_vm)}): range guard does not precede bitmask {hex(mask_vm)}"
        )

    clean_word = _encode_movz_x_imm(rd, ACTUATOR_MASK_LO_CLEAN, 16)
    patched_word = _encode_movz_x_imm(rd, ACTUATOR_MASK_LO_PATCHED, 16)
    if cur_word == clean_word and imm16 == ACTUATOR_MASK_LO_CLEAN:
        state = "needs_patch"
    elif cur_word == patched_word and imm16 == ACTUATOR_MASK_LO_PATCHED:
        state = "already_patched"
    else:
        raise VirtualAudioFixError(
            f"ActuatorSettingsFactory ({hex(mask_vm)}): unexpected bitmask imm16={hex(imm16)} "
            f"(expected {hex(ACTUATOR_MASK_LO_CLEAN)} or {hex(ACTUATOR_MASK_LO_PATCHED)})"
        )

    return ActuatorMaskSpec(
        func_vm=func_vm,
        mask_vm=mask_vm,
        mask_fileoff=_vm_to_fileoff(text_seg, text_sect, mask_vm, size=4),
        rd=rd,
        clean_word=clean_word,
        patched_word=patched_word,
        state=state,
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

    realtime_sect = _find_section(segments, "__TEXT", "__realtime")
    exec_sections: tuple[MachOSection, ...] = (
        (text_sect, realtime_sect) if realtime_sect is not None else (text_sect,)
    )
    oslog_sect = _find_section(segments, "__TEXT", "__oslogstring")
    string_sections: tuple[MachOSection, ...] = (
        (cstring_sect, oslog_sect) if oslog_sect is not None else (cstring_sect,)
    )

    last_sect_end = max(
        (s.fileoff + s.size for s in text_seg.sections if s.size > 0),
        default=text_seg.fileoff,
    )

    # --- Phase A: Round 5 telemetry-assertion anchors (gates applicability) ---
    assert_str_vm = _find_unique_cstr_vm(
        data, (cstring_sect,), ASSERT_CSTRING, "telemetry assertion", required=False
    )
    if assert_str_vm is None:
        return None

    # Resolve all remaining string anchors up front so we only scan __TEXT,__text ONCE.
    # (Delay failing on A12 strings until after the 24B156 telemetry predicate confirms
    # applicability, so 22H390 fails with the exact expected telemetry-predicate error.)
    assert_xrefs = _scan_adrp_add_xrefs(data, text_sect, {assert_str_vm}, max_gap_insns=1)[
        assert_str_vm
    ]
    if len(assert_xrefs) != 1:
        raise VirtualAudioFixError(
            f"expected unique xref to telemetry assertion string, found {len(assert_xrefs)}"
        )
    throw_xref_vm = assert_xrefs[0]

    # Scan backward from the throw site to find:
    #   (a) bl getProduct; bl getDSPGraphMode; cmp w0, #3; b.eq <reqOn>
    #   (b) bl initSpeakerSettings; adrp x8, <page>; ldr w8, [x8, #off]; cmp w8, #1; cset w8, eq
    scan_start_vm = max(text_sect.vmaddr, throw_xref_vm - BACKWARD_SCAN_BYTES)
    mode_checks: list[tuple[int, int, int]] = []  # (cmp_vm, get_product_vm, get_mode_vm)
    for vm in range(scan_start_vm, throw_xref_vm - 12, 4):
        fo = _vm_to_fileoff(text_seg, text_sect, vm, size=16)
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
        fo = _vm_to_fileoff(text_seg, text_sect, vm, size=20)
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
    clean_sites: list[tuple[int, int, int, tuple[int, int]]] = []
    patched_sites: list[tuple[int, int, int, int]] = []
    text_start_fo = text_sect.fileoff
    text_end_fo = text_sect.fileoff + text_sect.size
    for fo in range(text_start_fo, text_end_fo - 20, 4):
        vm = text_sect.vmaddr + (fo - text_start_fo)
        w0, w1, w2, w3 = struct.unpack_from("<4I", data, fo)
        if _decode_bl(vm, w0) != get_product_vm or _decode_bl(vm + 4, w1) != get_mode_vm:
            continue
        site_vm = vm + 8
        match = _matches_enable_tail(data, text_sect, site_vm)
        if match is not None:
            clean_sites.append((site_vm, match[0], match[1], (w2, w3)))
            continue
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
            fb_fo = text_sect.fileoff + (fallback_vm - text_sect.vmaddr)
            if fb_fo + 12 > text_end_fo:
                raise VirtualAudioFixError(f"invalid fallback target {hex(fallback_vm)}")
            wf0, wf1, wf2 = struct.unpack_from("<3I", data, fb_fo)
            if _is_cbz_w(wf0) is None or _is_and_w_reg(wf1) is None or _is_tbnz_bit0(fallback_vm + 8, wf2) is None:
                raise VirtualAudioFixError(f"unexpected fallback block at {hex(fallback_vm)}")
            patched_sites.append((site_vm, enable_vm, fallback_vm, cave_vm))

    if len(clean_sites) + len(patched_sites) != 1:
        raise VirtualAudioFixError(
            f"expected unique VirtualAudio telemetry-enable site, found "
            f"{len(clean_sites)} clean and {len(patched_sites)} patched"
        )

    if clean_sites:
        site_vm, enable_vm, fallback_vm, enable_old_words = clean_sites[0]
        telemetry_state = "needs_patch"
        telemetry_cave_vm: int | None = None
    else:
        site_vm, enable_vm, fallback_vm, telemetry_cave_vm = patched_sites[0]
        enable_old_words = None
        telemetry_state = "already_patched"

    # --- Phase B: Round 6 A12 (ProductID 24, 25) 9-factory discovery ---
    # 1 & 2. getDSPGraphMode -> ProductHasFeature + getDSPGraphMode legacy jump table.
    mode_phf_hits: list[tuple[int, int]] = []  # (bl_vm, phf_vm)
    for vm in range(get_mode_vm, min(text_sect.vmaddr + text_sect.size - 8, get_mode_vm + 0x40), 4):
        w0, w1 = struct.unpack_from("<2I", data, _vm_to_fileoff(text_seg, text_sect, vm, size=8))
        bl_t = _decode_bl(vm + 4, w1)
        if w0 == MOV_W1_0 and bl_t is not None:
            mode_phf_hits.append((vm + 4, bl_t))
    if len(mode_phf_hits) != 1:
        raise VirtualAudioFixError(
            f"getDSPGraphMode ({hex(get_mode_vm)}): expected unique `mov w1, #0; bl ProductHasFeature`, "
            f"found {len(mode_phf_hits)}"
        )
    mode_phf_bl_vm, product_has_feature_vm = mode_phf_hits[0]
    mode_legacy_vm = _find_legacy_branch_from_phf_call(
        data, text_seg, text_sect, mode_phf_bl_vm, product_has_feature_vm
    )

    # Factory 1: ProductHasFeature (lives in __TEXT,__realtime on 24B156).
    phf_jt = _find_jump_table_in_window(
        data, text_seg, exec_sections, product_has_feature_vm, 0x40, "ProductHasFeature"
    )
    phf_spec = _make_jt_patch_spec(
        data,
        "ProductHasFeature",
        phf_jt,
        ref_product=REF_PRODUCT_A13,
        equal_products=(REF_PRODUCT_XR, REF_PRODUCT_A13_SIBLING),
        require_b_hi_unknown=True,
    )
    # Verify ProductHasFeature's p=27 feature bitmask keeps bit 0 == 0 so all downstream
    # factories take their legacy ProductHasFeature(p, 0) == 0 switch tables.
    phf_ref_sect, phf_ref_fo = _vm_to_exec_section(
        text_seg, exec_sections, phf_spec.ref_target_vm, size=12
    )
    _ = phf_ref_sect
    phf_ref_words = struct.unpack_from("<3I", data, phf_ref_fo)
    phf_mask_imm = next(
        (m[1] for w in phf_ref_words if (m := _decode_movz_w_imm(w)) is not None and m[0] == 8),
        None,
    )
    if phf_mask_imm is None or phf_mask_imm == 0 or (phf_mask_imm & 1) != 0:
        raise VirtualAudioFixError(
            f"ProductHasFeature p={REF_PRODUCT_A13} ({hex(phf_spec.ref_target_vm)}) has unexpected "
            f"feature mask {phf_mask_imm!r} (bit 0 must be 0)"
        )

    # Factory 2: getDSPGraphMode legacy jump table (returns mode=1 AUStrip for p=27/28).
    mode_jt = _find_jump_table_in_window(
        data, text_seg, exec_sections, mode_legacy_vm, 0x40, "getDSPGraphMode"
    )
    mode_spec = _make_jt_patch_spec(
        data,
        "getDSPGraphMode",
        mode_jt,
        ref_product=REF_PRODUCT_A13,
        equal_products=(REF_PRODUCT_XR, REF_PRODUCT_A13_SIBLING),
        require_b_hi_unknown=True,
    )
    mode_ref_fo = _vm_to_fileoff(text_seg, text_sect, mode_spec.ref_target_vm, size=4)
    if struct.unpack_from("<I", data, mode_ref_fo)[0] != MOV_W0_1:
        raise VirtualAudioFixError(
            f"getDSPGraphMode p={REF_PRODUCT_A13} ({hex(mode_spec.ref_target_vm)}) does not return mode=1"
        )

    # Resolve all 6 string anchors for Factories 3..9 in a single __TEXT,__text xref scan.
    speaker_str_vm = _find_unique_cstr_vm(
        data, (cstring_sect,), SPEAKER_FACTORY_CSTRING, "SpeakerSettingsFactory_Aspen.cpp"
    )
    platform_str_vm = _find_unique_cstr_vm(
        data, (cstring_sect,), PLATFORM_ATTR_CSTRING, "PlatformAttributes unknown"
    )
    routing_handlers_str_vm = _find_unique_cstr_vm(
        data, string_sections, ROUTING_HANDLERS_OSLOG, "RoutingHandlersFactory unknown"
    )
    routing_db_str_vm = _find_unique_cstr_vm(
        data, string_sections, ROUTING_DB_OSLOG, "RoutingDatabaseFactory unknown"
    )
    transducer_str_vm = _find_unique_cstr_vm(
        data, string_sections, TRANSDUCER_DB_OSLOG, "TransducerDB unknown"
    )
    actuator_str_vm = _find_unique_cstr_vm(
        data, (cstring_sect,), ACTUATOR_FACTORY_CSTRING, "ActuatorSettingsFactory_Aspen.cpp"
    )
    device_mic_str_vm = _find_unique_cstr_vm(
        data, string_sections, DEVICE_SETTINGS_MIC_OSLOG, "DeviceSettingsFactory mic policy"
    )
    assert speaker_str_vm is not None
    assert platform_str_vm is not None
    assert routing_handlers_str_vm is not None
    assert routing_db_str_vm is not None
    assert transducer_str_vm is not None
    assert actuator_str_vm is not None
    assert device_mic_str_vm is not None

    a12_xrefs = _scan_adrp_add_xrefs(
        data,
        text_sect,
        {
            speaker_str_vm,
            platform_str_vm,
            routing_handlers_str_vm,
            routing_db_str_vm,
            transducer_str_vm,
            actuator_str_vm,
            device_mic_str_vm,
        },
        max_gap_insns=1,
    )

    # Factory 3: SpeakerSettingsFactory_Aspen (via initSpeakerSettings -> bl getProduct; bl factory).
    speaker_factory_hits: list[int] = []
    for vm in range(
        init_settings_vm, min(text_sect.vmaddr + text_sect.size - 8, init_settings_vm + 0x60), 4
    ):
        w0, w1 = struct.unpack_from("<2I", data, _vm_to_fileoff(text_seg, text_sect, vm, size=8))
        if _decode_bl(vm, w0) == get_product_vm:
            t_fac = _decode_bl(vm + 4, w1)
            if t_fac is not None:
                speaker_factory_hits.append(t_fac)
    if len(speaker_factory_hits) != 1:
        raise VirtualAudioFixError(
            f"initSpeakerSettings ({hex(init_settings_vm)}): expected unique "
            f"`bl getProduct; bl SpeakerSettingsFactory`, found {len(speaker_factory_hits)}"
        )
    speaker_factory_vm = speaker_factory_hits[0]
    speaker_legacy_vm = _find_unique_phf_legacy_branch(
        data,
        text_seg,
        text_sect,
        speaker_factory_vm,
        min(text_sect.vmaddr + text_sect.size, speaker_factory_vm + 0x50),
        product_has_feature_vm,
        "SpeakerSettingsFactory",
    )
    speaker_jt = _find_jump_table_in_window(
        data, text_seg, exec_sections, speaker_legacy_vm, 0x40, "SpeakerSettingsFactory"
    )
    speaker_xrefs = tuple(a12_xrefs[speaker_str_vm])
    if not speaker_xrefs:
        raise VirtualAudioFixError("missing xref to SpeakerSettingsFactory_Aspen.cpp")
    speaker_spec = _make_jt_patch_spec(
        data,
        "SpeakerSettingsFactory",
        speaker_jt,
        text_seg=text_seg,
        text_sect=text_sect,
        ref_product=REF_PRODUCT_A13,
        equal_products=(REF_PRODUCT_A13_SIBLING,),
        unknown_xref_vms=speaker_xrefs,
    )

    # Factory 4: PlatformAttributes.
    plat_xrefs = a12_xrefs[platform_str_vm]
    if len(plat_xrefs) != 1:
        raise VirtualAudioFixError(
            f"PlatformAttributes: expected unique unknown-string xref, found {len(plat_xrefs)}"
        )
    plat_func_vm = _find_enclosing_pacibsp(data, text_seg, text_sect, plat_xrefs[0])
    plat_legacy_vm = _find_unique_phf_legacy_branch(
        data,
        text_seg,
        text_sect,
        plat_func_vm,
        plat_xrefs[0],
        product_has_feature_vm,
        "PlatformAttributes",
    )
    plat_jt = _find_jump_table_in_window(
        data, text_seg, exec_sections, plat_legacy_vm, 0x40, "PlatformAttributes"
    )
    plat_spec = _make_jt_patch_spec(
        data,
        "PlatformAttributes",
        plat_jt,
        text_seg=text_seg,
        text_sect=text_sect,
        ref_product=REF_PRODUCT_A13,
        equal_products=(REF_PRODUCT_XR, REF_PRODUCT_A13_SIBLING),
        require_b_hi_unknown=True,
        unknown_xref_vms=(plat_xrefs[0],),
    )

    # Factory 5: RoutingHandlersFactory.
    rh_xrefs = a12_xrefs[routing_handlers_str_vm]
    if len(rh_xrefs) != 1:
        raise VirtualAudioFixError(
            f"RoutingHandlersFactory: expected unique unknown-string xref, found {len(rh_xrefs)}"
        )
    rh_func_vm = _find_enclosing_pacibsp(data, text_seg, text_sect, rh_xrefs[0])
    rh_legacy_vm = _find_unique_phf_legacy_branch(
        data,
        text_seg,
        text_sect,
        rh_func_vm,
        rh_xrefs[0],
        product_has_feature_vm,
        "RoutingHandlersFactory",
    )
    rh_jt = _find_jump_table_in_window(
        data, text_seg, exec_sections, rh_legacy_vm, 0x40, "RoutingHandlersFactory"
    )
    rh_spec = _make_jt_patch_spec(
        data,
        "RoutingHandlersFactory",
        rh_jt,
        text_seg=text_seg,
        text_sect=text_sect,
        ref_product=REF_PRODUCT_A13,
        equal_products=(REF_PRODUCT_XR, REF_PRODUCT_A13_SIBLING),
        unknown_xref_vms=(rh_xrefs[0],),
    )

    # Factory 6: RoutingDatabaseFactory + buildRDB_d42 dynamic getBoardPrefix cave.
    rdb_xrefs = a12_xrefs[routing_db_str_vm]
    if len(rdb_xrefs) != 1:
        raise VirtualAudioFixError(
            f"RoutingDatabaseFactory: expected unique unknown-string xref, found {len(rdb_xrefs)}"
        )
    rdb_func_vm = _find_enclosing_pacibsp(data, text_seg, text_sect, rdb_xrefs[0])
    rdb_legacy_vm = _find_unique_phf_legacy_branch(
        data,
        text_seg,
        text_sect,
        rdb_func_vm,
        rdb_xrefs[0],
        product_has_feature_vm,
        "RoutingDatabaseFactory",
    )
    rdb_jt = _find_jump_table_in_window(
        data, text_seg, exec_sections, rdb_legacy_vm, 0x40, "RoutingDatabaseFactory"
    )
    rdb_spec = _make_jt_patch_spec(
        data,
        "RoutingDatabaseFactory",
        rdb_jt,
        text_seg=text_seg,
        text_sect=text_sect,
        ref_product=REF_PRODUCT_A13,
        unknown_xref_vms=(rdb_xrefs[0],),
    )
    board_prefix_spec = _discover_board_prefix_spec(
        data,
        text_seg,
        text_sect,
        exec_sections,
        rdb_spec.ref_target_vm,
        get_product_vm,
        last_sect_end,
    )

    # Factory 7: DeviceSettings_Aspen TransducerDB (copy p=26, 4-mic DB, NOT p=27!).
    tdb_xrefs = sorted(a12_xrefs[transducer_str_vm])
    if not tdb_xrefs:
        raise VirtualAudioFixError("TransducerDB: missing unknown-string xref")
    tdb_funcs = {
        _find_enclosing_pacibsp(data, text_seg, text_sect, x) for x in tdb_xrefs
    }
    if len(tdb_funcs) != 1:
        raise VirtualAudioFixError(
            f"TransducerDB: expected all unknown-string xrefs in one function, found {len(tdb_funcs)}"
        )
    tdb_func_vm = next(iter(tdb_funcs))
    tdb_legacy_vm = _find_unique_phf_legacy_branch(
        data,
        text_seg,
        text_sect,
        tdb_func_vm,
        tdb_xrefs[0],
        product_has_feature_vm,
        "TransducerDB",
    )
    tdb_jt = _find_jump_table_in_window(
        data, text_seg, exec_sections, tdb_legacy_vm, 0x40, "TransducerDB"
    )
    tdb_spec = _make_jt_patch_spec(
        data,
        "TransducerDB",
        tdb_jt,
        text_seg=text_seg,
        text_sect=text_sect,
        ref_product=REF_PRODUCT_XR,
        distinct_products=(REF_PRODUCT_A13,),
        unknown_xref_vms=tuple(tdb_xrefs),
    )

    # Factory 8: ActuatorSettingsFactory_Aspen bitmask.
    actuator_spec = _discover_actuator_mask_spec(
        data,
        text_seg,
        text_sect,
        a12_xrefs[actuator_str_vm],
        product_has_feature_vm,
    )

    # Factory 9: DeviceSettingsFactory built-in mic policy.
    mic_xrefs = a12_xrefs[device_mic_str_vm]
    if len(mic_xrefs) != 1:
        raise VirtualAudioFixError(
            f"DeviceSettingsFactory: expected unique unknown-string xref, found {len(mic_xrefs)}"
        )
    mic_func_vm = _find_enclosing_pacibsp(data, text_seg, text_sect, mic_xrefs[0])
    mic_legacy_vm = _find_unique_phf_legacy_branch(
        data,
        text_seg,
        text_sect,
        mic_func_vm,
        mic_xrefs[0],
        product_has_feature_vm,
        "DeviceSettingsFactory",
    )
    mic_jt = _find_jump_table_in_window(
        data, text_seg, exec_sections, mic_legacy_vm, 0x40, "DeviceSettingsFactory"
    )
    mic_spec = _make_jt_patch_spec(
        data,
        "DeviceSettingsFactory",
        mic_jt,
        text_seg=text_seg,
        text_sect=text_sect,
        ref_product=REF_PRODUCT_A13,
        equal_products=(REF_PRODUCT_XR, REF_PRODUCT_A13_SIBLING),
        require_b_hi_unknown=True,
        unknown_xref_vms=(mic_xrefs[0],),
    )

    jump_tables = (
        phf_spec,
        mode_spec,
        speaker_spec,
        plat_spec,
        rh_spec,
        rdb_spec,
        tdb_spec,
        mic_spec,
    )

    # --- Global state validation (fail closed on partial / mixed states) ---
    a12_component_states: dict[str, str] = {
        **{jt.name: jt.state for jt in jump_tables},
        "ActuatorSettingsFactory": actuator_spec.state,
        "buildRDB_d42_prefix": board_prefix_spec.state,
    }
    unique_a12_states = set(a12_component_states.values())
    if len(unique_a12_states) != 1:
        summary = ", ".join(f"{k}={v}" for k, v in a12_component_states.items())
        raise VirtualAudioFixError(f"partial or inconsistent A12 patch state: {summary}")
    a12_state = next(iter(unique_a12_states))

    if telemetry_state == "needs_patch" and a12_state == "already_patched":
        raise VirtualAudioFixError(
            "inconsistent patch state: A12 factories are patched without telemetry trampoline"
        )

    if telemetry_state == "already_patched" and a12_state == "already_patched":
        assert telemetry_cave_vm is not None
        expected_prefix_cave = telemetry_cave_vm + TRAMPOLINE_BYTES
        if board_prefix_spec.prefix_cave_vm != expected_prefix_cave:
            raise VirtualAudioFixError(
                f"unexpected prefix cave location {hex(board_prefix_spec.prefix_cave_vm or 0)} "
                f"(expected {hex(expected_prefix_cave)})"
            )
        overall_state = "already_patched"
    else:
        # Either clean stock 24B156 (telemetry=needs_patch, a12=needs_patch)
        # or Round 5 telemetry-only binary upgrading to Round 6 (telemetry=already_patched, a12=needs_patch).
        overall_state = "needs_patch"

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
        enable_old_words=enable_old_words,
        telemetry_state=telemetry_state,
        a12_state=a12_state,
        state=overall_state,
        cave_vm=telemetry_cave_vm,
        product_has_feature_vm=product_has_feature_vm,
        speaker_settings_factory_vm=speaker_factory_vm,
        jump_tables=jump_tables,
        actuator_mask=actuator_spec,
        board_prefix=board_prefix_spec,
    )


def _apply_guarded_patches(
    original: bytes,
    patches: list[tuple[str, int, bytes, bytes]],
) -> bytes:
    """All-or-nothing guarded preflight and application on an in-memory copy."""
    if not patches:
        raise VirtualAudioFixError("refusing empty patch plan")
    intervals: list[tuple[int, int, str]] = []
    for label, fileoff, expected_old, replacement in patches:
        if not expected_old or len(expected_old) != len(replacement):
            raise VirtualAudioFixError(f"invalid patch record lengths for {label}")
        end = fileoff + len(expected_old)
        if fileoff < 0 or end > len(original):
            raise VirtualAudioFixError(f"patch {label} out of file bounds ({hex(fileoff)}..{hex(end)})")
        actual = original[fileoff:end]
        if actual != expected_old:
            raise VirtualAudioFixError(
                f"pre-image mismatch for {label} at {hex(fileoff)}: "
                f"expected {expected_old.hex()}, found {actual.hex()}"
            )
        intervals.append((fileoff, end, label))

    intervals.sort()
    for (s0, e0, l0), (s1, _e1, l1) in zip(intervals, intervals[1:]):
        if s1 < e0:
            raise VirtualAudioFixError(
                f"overlapping patch records {l0} ({hex(s0)}..{hex(e0)}) and {l1} (starts {hex(s1)})"
            )

    buf = bytearray(original)
    for _label, fileoff, _expected_old, replacement in patches:
        buf[fileoff : fileoff + len(replacement)] = replacement
    return bytes(buf)


# ---------------------------------------------------------------------------
# Code-signing & atomic publication
# ---------------------------------------------------------------------------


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
        "telemetryState": anchors.telemetry_state,
        "a12State": anchors.a12_state,
        "a12Products": list(A12_PRODUCTS),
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
        "productHasFeatureVm": hex(anchors.product_has_feature_vm),
        "speakerSettingsFactoryVm": hex(anchors.speaker_settings_factory_vm),
        "routingDatabaseBuilderVm": hex(anchors.board_prefix.builder_vm),
        "getBoardPrefixVm": hex(anchors.board_prefix.get_board_prefix_vm),
        "prefixSiteVm": hex(anchors.board_prefix.prefix_site_vm),
        "prefixCaveVm": (
            hex(anchors.board_prefix.prefix_cave_vm)
            if anchors.board_prefix.prefix_cave_vm is not None
            else None
        ),
        "actuatorMaskVm": hex(anchors.actuator_mask.mask_vm),
        "jumpTables": [
            {
                "name": jt.name,
                "tableVm": hex(jt.table.table_vm),
                "baseVm": hex(jt.table.base_vm),
                "indexBase": jt.table.index_base,
                "refProduct": jt.ref_product,
                "refTargetVm": hex(jt.ref_target_vm),
                "targets": list(A12_PRODUCTS),
                "state": jt.state,
            }
            for jt in anchors.jump_tables
        ],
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

    segments = _parse_macho64_segments(original)
    text_seg = next(s for s in segments if s.segname == "__TEXT")

    patches: list[tuple[str, int, bytes, bytes]] = []

    if anchors.telemetry_state == "needs_patch":
        # Stock 24B156: allocate contiguous 56-byte zero cave for telemetry (40B) + prefix (16B).
        cave_vm = _find_zero_cave(original, text_seg, anchors.text_seg_last_sect_end, TOTAL_CAVE_BYTES)
        cave_fo = text_seg.fileoff + (cave_vm - text_seg.vmaddr)
        prefix_cave_vm = cave_vm + TRAMPOLINE_BYTES
        prefix_cave_fo = cave_fo + TRAMPOLINE_BYTES
        site_fo = anchors.text_fileoff + (anchors.enable_site_vm - anchors.text_vm)
        assert anchors.enable_old_words is not None

        trampoline = _build_trampoline(
            cave_vm,
            anchors.init_settings_vm,
            anchors.telemetry_flag_vm,
            anchors.enable_target_vm,
            anchors.fallback_target_vm,
        )
        site_branch = _encode_b(anchors.enable_site_vm, cave_vm)
        patches.append(
            (
                "telemetry_trampoline_cave",
                cave_fo,
                b"\x00" * TRAMPOLINE_BYTES,
                struct.pack(f"<{TRAMPOLINE_WORDS}I", *trampoline),
            )
        )
        patches.append(
            (
                "telemetry_enable_site",
                site_fo,
                struct.pack("<2I", *anchors.enable_old_words),
                struct.pack("<2I", site_branch, NOP_WORD),
            )
        )
    else:
        # Round 5 -> Round 6 upgrade: keep verified telemetry trampoline at cave_vm,
        # require 16 bytes of zero padding directly following it at cave_vm + 0x28.
        assert anchors.cave_vm is not None
        cave_vm = anchors.cave_vm
        prefix_cave_vm = cave_vm + TRAMPOLINE_BYTES
        prefix_cave_fo = text_seg.fileoff + (prefix_cave_vm - text_seg.vmaddr)
        seg_end = text_seg.fileoff + text_seg.filesize
        if not (anchors.text_seg_last_sect_end <= prefix_cave_fo and prefix_cave_fo + PREFIX_CAVE_BYTES <= seg_end):
            raise VirtualAudioFixError(
                f"insufficient __TEXT padding after existing telemetry cave {hex(cave_vm)} "
                f"for {PREFIX_CAVE_BYTES}-byte prefix cave"
            )
        if original[prefix_cave_fo : prefix_cave_fo + PREFIX_CAVE_BYTES] != b"\x00" * PREFIX_CAVE_BYTES:
            raise VirtualAudioFixError(
                f"non-zero bytes at {hex(prefix_cave_vm)} after existing telemetry cave {hex(cave_vm)}"
            )

    # A12 Component 1..8: Jump-table entries for ProductID = 24, 25.
    for jt_spec in anchors.jump_tables:
        new_rel_bytes = struct.pack("<i", jt_spec.ref_rel32)
        for product_id, old_rel32 in jt_spec.old_rel32_by_product:
            idx = product_id - jt_spec.table.index_base
            entry_fo = jt_spec.table.table_fileoff + idx * 4
            patches.append(
                (
                    f"jt:{jt_spec.name}:p{product_id}",
                    entry_fo,
                    struct.pack("<i", old_rel32),
                    new_rel_bytes,
                )
            )

    # A12 Component 9: ActuatorSettingsFactory bitmask (bits 24, 25).
    act = anchors.actuator_mask
    patches.append(
        (
            "actuator_mask",
            act.mask_fileoff,
            struct.pack("<I", act.clean_word),
            struct.pack("<I", act.patched_word),
        )
    )

    # A12 Component 10: buildRDB_d42 dynamic getBoardPrefix cave + branch.
    bp = anchors.board_prefix
    prefix_cave_words = _build_prefix_cave(
        prefix_cave_vm,
        anchors.get_product_vm,
        bp.sub_x0_word,
        bp.prefix_site_vm + 8,
    )
    prefix_branch = _encode_b(bp.prefix_site_vm, prefix_cave_vm)
    patches.append(
        (
            "rdb_prefix_cave",
            prefix_cave_fo,
            b"\x00" * PREFIX_CAVE_BYTES,
            struct.pack(f"<{PREFIX_CAVE_WORDS}I", *prefix_cave_words),
        )
    )
    patches.append(
        (
            "rdb_prefix_site",
            bp.prefix_site_fileoff,
            struct.pack("<2I", bp.sub_x0_word, MOV_W1_27),
            struct.pack("<2I", prefix_branch, NOP_WORD),
        )
    )

    # Preflight every record even during --check so check mode guarantees patchability.
    patched_bytes = _apply_guarded_patches(original, patches)

    # Re-resolve from the patched bytes before publishing to guarantee idempotency.
    verify_anchors = _discover_anchors(patched_bytes)
    if (
        verify_anchors is None
        or verify_anchors.state != "already_patched"
        or verify_anchors.cave_vm != cave_vm
        or verify_anchors.board_prefix.prefix_cave_vm != prefix_cave_vm
    ):
        raise VirtualAudioFixError("post-patch semantic verification failed")

    if check_only:
        return {
            **_format_report(src_path, original, anchors),
            "caveVm": hex(cave_vm),
            "prefixCaveVm": hex(prefix_cave_vm),
            "checkOnly": True,
        }

    identifier = _read_codesign_identifier(src_path) if resign else ""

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
    parser = argparse.ArgumentParser(
        description="Semantic VirtualAudio telemetry + A12 product restoration patcher"
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_audit = sub.add_parser("audit", help="Inspect a VirtualAudio Mach-O without modifying it")
    p_audit.add_argument("input", type=Path)

    p_patch = sub.add_parser(
        "patch",
        help="Semantically patch VirtualAudio telemetry stream usage and A12 product factories",
    )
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
