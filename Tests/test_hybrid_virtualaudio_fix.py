#!/usr/bin/env python3
"""Unit and exact-firmware tests for scripts/hybrid_virtualaudio_fix.py."""

from __future__ import annotations

import os
from pathlib import Path
import struct
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import hybrid_virtualaudio_fix as hva  # noqa: E402

VA22_PATH = Path(
    os.environ.get(
        "LITER8_VA22_PATH",
        "/tmp/r5_audio_mnt22/Library/Audio/Plug-Ins/HAL/VirtualAudio.plugin/VirtualAudio",
    )
)
VA24_PATH = Path(
    os.environ.get(
        "LITER8_VA24_PATH",
        "/tmp/r5_audio_mnt24/Library/Audio/Plug-Ins/HAL/VirtualAudio.plugin/VirtualAudio",
    )
)
VA24_R5_PATH = Path(os.environ["LITER8_VA24_R5_PATH"]) if "LITER8_VA24_R5_PATH" in os.environ else None


def _encode_adrp(pc: int, target_page: int, rd: int) -> int:
    delta = (target_page - (pc & ~0xFFF)) >> 12
    imm21 = delta & 0x1FFFFF
    return 0x90000000 | ((imm21 & 0x3) << 29) | (((imm21 >> 2) & 0x7FFFF) << 5) | rd


def _encode_add_imm(rd: int, rn: int, imm12: int) -> int:
    return 0x91000000 | ((imm12 & 0xFFF) << 10) | (rn << 5) | rd


def _encode_sub_w_imm(rd: int, rn: int, imm12: int) -> int:
    return 0x51000000 | ((imm12 & 0xFFF) << 10) | (rn << 5) | rd


def _encode_cmp_w_imm(rn: int, imm12: int) -> int:
    return 0x7100001F | ((imm12 & 0xFFF) << 10) | (rn << 5)


def _encode_cmp_x_imm(rn: int, imm12: int) -> int:
    return 0xF100001F | ((imm12 & 0xFFF) << 10) | (rn << 5)


def _encode_bcond(pc: int, target: int, cond: int) -> int:
    disp = target - pc
    assert disp % 4 == 0
    return 0x54000000 | (((disp // 4) & 0x7FFFF) << 5) | (cond & 0xF)


def _encode_cbz_w(pc: int, target: int, rt: int) -> int:
    disp = target - pc
    assert disp % 4 == 0
    return 0x34000000 | (((disp // 4) & 0x7FFFF) << 5) | (rt & 0x1F)


def _encode_tbnz_bit0(pc: int, target: int, rt: int) -> int:
    disp = target - pc
    assert disp % 4 == 0
    return 0x37000000 | (((disp // 4) & 0x3FFF) << 5) | (rt & 0x1F)


def _encode_mov_w_reg(rd: int, rm: int) -> int:
    return 0x2A0003E0 | ((rm & 0x1F) << 16) | (rd & 0x1F)


def _encode_movz_w_imm(rd: int, imm16: int) -> int:
    return 0x52800000 | ((imm16 & 0xFFFF) << 5) | (rd & 0x1F)


def _encode_movk_x_imm(rd: int, imm16: int, shift: int) -> int:
    hw = shift // 16
    return 0xF2800000 | (hw << 21) | ((imm16 & 0xFFFF) << 5) | (rd & 0x1F)


def _emit_jump_table_dispatch(
    buf: bytearray,
    *,
    dispatch_start: int,
    prod_reg: int,
    index_base: int,
    max_index: int,
    b_hi_target: int,
    table_vm: int,
) -> int:
    """Emit standard LLVM ARM64 signed-rel32 switch dispatch and return `adr` base_vm."""
    pc = dispatch_start
    if index_base == 0:
        struct.pack_into("<I", buf, pc, _encode_cmp_w_imm(prod_reg, max_index))
        pc += 4
        struct.pack_into("<I", buf, pc, _encode_bcond(pc, b_hi_target, 8))  # b.hi
        pc += 4
        struct.pack_into("<I", buf, pc, _encode_mov_w_reg(16, prod_reg))
        pc += 4
    else:
        struct.pack_into("<I", buf, pc, _encode_sub_w_imm(16, prod_reg, index_base))
        pc += 4
        struct.pack_into("<I", buf, pc, _encode_cmp_w_imm(16, max_index))
        pc += 4
        struct.pack_into("<I", buf, pc, _encode_bcond(pc, b_hi_target, 8))  # b.hi
        pc += 4
    struct.pack_into("<I", buf, pc, _encode_cmp_x_imm(16, max_index))
    pc += 4
    struct.pack_into("<I", buf, pc, 0x9A9F9210)  # csel x16, x16, xzr, ls
    pc += 4
    struct.pack_into("<I", buf, pc, _encode_adrp(pc, table_vm & ~0xFFF, 17))
    pc += 4
    struct.pack_into("<I", buf, pc, _encode_add_imm(17, 17, table_vm & 0xFFF))
    pc += 4
    struct.pack_into("<I", buf, pc, 0xB8B07A30)  # ldrsw x16, [x17, x16, lsl #2]
    pc += 4
    base_vm = pc
    struct.pack_into("<I", buf, pc, 0x10000011)  # adr x17, .
    pc += 4
    struct.pack_into("<I", buf, pc, 0x8B100230)  # add x16, x17, x16
    pc += 4
    struct.pack_into("<I", buf, pc, 0xD61F0200)  # br x16
    return base_vm


def _fill_jump_table(
    buf: bytearray,
    *,
    table_vm: int,
    base_vm: int,
    index_base: int,
    max_index: int,
    default_target: int,
    overrides: dict[int, int],
) -> None:
    for idx in range(max_index + 1):
        prod = idx + index_base
        tgt = overrides.get(prod, default_target)
        struct.pack_into("<i", buf, table_vm + idx * 4, tgt - base_vm)


def _build_synthetic_va(
    *,
    include_assert_str: bool = True,
    duplicate_str: bool = False,
    duplicate_enable_site: bool = False,
    zero_padding: bool = True,
    tamper_enable: bool = False,
    prepatch_r5: bool = False,
    r5_dirty_prefix_padding: bool = False,
    partial_jt_product_only: bool = False,
    partial_single_factory: bool = False,
    tamper_actuator_mask: bool = False,
    tamper_phf_bit0_set: bool = False,
    tamper_transducer_p26_eq_p27: bool = False,
    tamper_board_prefix_missing_25: bool = False,
    omit_a12_string: bytes | None = None,
) -> bytes:
    """Build a thin ARM64 Mach-O mirroring 24B156 VirtualAudio's telemetry + 9 A12 factories."""
    text_seg_size = 0x7000
    data_size = 0x1000
    buf = bytearray(text_seg_size + data_size)

    text_sect_vm, text_sect_sz = 0x1000, 0x3000
    rt_sect_vm, rt_sect_sz = 0x4000, 0x0800
    cstr_sect_vm, cstr_sect_sz = 0x4800, 0x0400
    oslog_sect_vm, oslog_sect_sz = 0x4C00, 0x0400
    # Trailing zero padding inside __TEXT: [0x5000..0x7000) -> page-aligned cave at 0x5000.

    # Mach-O header: 1 LC_SEGMENT_64 (__TEXT) with 4 sections (__text, __realtime, __cstring, __oslogstring).
    nsects = 4
    cmdsize = 72 + nsects * 80
    struct.pack_into("<IIIIIIII", buf, 0, hva.MH_MAGIC_64, hva.CPU_TYPE_ARM64, 0, 2, 1, cmdsize, 0, 0)
    struct.pack_into(
        "<II16sQQQQIIII",
        buf,
        32,
        hva.LC_SEGMENT_64,
        cmdsize,
        b"__TEXT",
        0,
        text_seg_size,
        0,
        text_seg_size,
        5,
        5,
        nsects,
        0,
    )
    sections = (
        (b"__text", text_sect_vm, text_sect_sz, 2, 0x80000400),
        (b"__realtime", rt_sect_vm, rt_sect_sz, 2, 0x80000400),
        (b"__cstring", cstr_sect_vm, cstr_sect_sz, 0, 0x2),
        (b"__oslogstring", oslog_sect_vm, oslog_sect_sz, 0, 0x2),
    )
    for idx, (sname, vm, sz, align, flags) in enumerate(sections):
        struct.pack_into(
            "<16s16sQQIIIIIIII",
            buf,
            32 + 72 + idx * 80,
            sname,
            b"__TEXT",
            vm,
            sz,
            vm,
            align,
            0,
            0,
            flags,
            0,
            0,
            0,
        )

    # Populate __TEXT,__cstring and __TEXT,__oslogstring.
    str_vms: dict[bytes, int] = {}
    c_pos = cstr_sect_vm
    for s in (
        hva.ASSERT_CSTRING,
        hva.SPEAKER_FACTORY_CSTRING,
        hva.PLATFORM_ATTR_CSTRING,
        hva.ACTUATOR_FACTORY_CSTRING,
    ):
        if s == hva.ASSERT_CSTRING and not include_assert_str:
            continue
        if s == omit_a12_string:
            continue
        raw = s + b"\x00"
        buf[c_pos : c_pos + len(raw)] = raw
        str_vms[s] = c_pos
        c_pos += len(raw) + 1
        if s == hva.ASSERT_CSTRING and duplicate_str:
            buf[c_pos : c_pos + len(raw)] = raw
            c_pos += len(raw) + 1

    o_pos = oslog_sect_vm
    for s in (
        hva.ROUTING_HANDLERS_OSLOG,
        hva.ROUTING_DB_OSLOG,
        hva.TRANSDUCER_DB_OSLOG,
        hva.DEVICE_SETTINGS_MIC_OSLOG,
    ):
        if s == omit_a12_string:
            continue
        raw = s + b"\x00"
        buf[o_pos : o_pos + len(raw)] = raw
        str_vms[s] = o_pos
        o_pos += len(raw) + 1

    def emit_str_xref(pc: int, reg: int, needle: bytes) -> None:
        if needle not in str_vms:
            return
        svm = str_vms[needle]
        struct.pack_into("<I", buf, pc, _encode_adrp(pc, svm & ~0xFFF, reg))
        struct.pack_into("<I", buf, pc + 4, _encode_add_imm(reg, reg, svm & 0xFFF))

    # Core helper VMs.
    get_product_vm = 0x1010
    get_mode_vm = 0x1500
    init_settings_vm = 0x1040
    speaker_factory_vm = 0x1700
    product_has_feature_vm = 0x4000  # lives in __TEXT,__realtime
    get_board_prefix_vm = 0x2600
    build_rdb_d42_vm = 0x2500
    flag_vm = 0x7148

    struct.pack_into("<I", buf, get_product_vm, 0xD65F03C0)  # ret

    # initSpeakerSettings (0x1040): calls `bl getProduct; bl SpeakerSettingsFactory`.
    struct.pack_into("<I", buf, init_settings_vm + 0x00, hva.PACIBSP_WORD)
    struct.pack_into("<I", buf, init_settings_vm + 0x04, hva._encode_bl(init_settings_vm + 0x04, get_product_vm))
    struct.pack_into("<I", buf, init_settings_vm + 0x08, hva._encode_bl(init_settings_vm + 0x08, speaker_factory_vm))
    struct.pack_into("<I", buf, init_settings_vm + 0x0C, 0xD65F0FFF)

    # Assert function (0x1100..0x1180).
    req_on_vm = 0x1140
    struct.pack_into("<I", buf, 0x1100, hva._encode_bl(0x1100, get_product_vm))
    struct.pack_into("<I", buf, 0x1104, hva._encode_bl(0x1104, get_mode_vm))
    struct.pack_into("<I", buf, 0x1108, hva.CMP_W0_3)
    struct.pack_into("<I", buf, 0x110C, _encode_bcond(0x110C, req_on_vm, 0))
    struct.pack_into("<I", buf, 0x1120, hva._encode_bl(0x1120, init_settings_vm))
    struct.pack_into("<I", buf, 0x1124, _encode_adrp(0x1124, flag_vm & ~0xFFF, 8))
    struct.pack_into("<I", buf, 0x1128, hva._encode_ldr_w_uimm(8, 8, flag_vm & 0xFFF))
    struct.pack_into("<I", buf, 0x112C, hva.CMP_W8_1)
    struct.pack_into("<I", buf, 0x1130, hva.CSET_W8_EQ)
    emit_str_xref(0x1160, 1, hva.ASSERT_CSTRING)

    # Telemetry-enable site (0x1300).
    def emit_enable_site(base: int) -> None:
        struct.pack_into("<I", buf, base, hva._encode_bl(base, get_product_vm))
        struct.pack_into("<I", buf, base + 4, hva._encode_bl(base + 4, get_mode_vm))
        site_vm = base + 8
        enable_vm = site_vm + 8
        fb_vm = site_vm + 0x20
        struct.pack_into("<I", buf, site_vm, hva.CMP_W0_3 if not tamper_enable else hva.NOP_WORD)
        struct.pack_into("<I", buf, site_vm + 4, _encode_bcond(site_vm + 4, fb_vm, 1))
        struct.pack_into("<I", buf, enable_vm + 0x00, 0x92407E68)  # and x8, x19, #0xffffffff
        struct.pack_into("<I", buf, enable_vm + 0x04, 0x927EF908)  # and x8, x8, #~2
        struct.pack_into("<I", buf, enable_vm + 0x08, 0xF100051F)  # cmp x8, #1
        struct.pack_into("<I", buf, enable_vm + 0x0C, 0x1A9F17F5)  # cset w21, eq
        struct.pack_into("<I", buf, fb_vm + 0x00, 0x340000B5)      # cbz w21, +0x14
        struct.pack_into("<I", buf, fb_vm + 0x04, 0x0A1702C8)      # and w8, w22, w23
        struct.pack_into("<I", buf, fb_vm + 0x08, _encode_tbnz_bit0(fb_vm + 8, enable_vm, 8))

    emit_enable_site(0x1300)
    if duplicate_enable_site:
        emit_enable_site(0x1400)

    # --- Factory 1: ProductHasFeature in __TEXT,__realtime (0x4000) ---
    phf_tbl_vm = 0x4200
    phf_unk_vm = 0x4080
    phf_ref_vm = 0x4050
    phf_base = _emit_jump_table_dispatch(
        buf,
        dispatch_start=product_has_feature_vm,
        prod_reg=0,
        index_base=0,
        max_index=48,
        b_hi_target=phf_unk_vm,
        table_vm=phf_tbl_vm,
    )
    phf_mask = 0x8033 if tamper_phf_bit0_set else 0x8032
    struct.pack_into("<I", buf, phf_ref_vm + 0, _encode_cmp_w_imm(1, 0x10))
    struct.pack_into("<I", buf, phf_ref_vm + 4, _encode_bcond(phf_ref_vm + 4, phf_unk_vm, 2))
    struct.pack_into("<I", buf, phf_ref_vm + 8, _encode_movz_w_imm(8, phf_mask))
    phf_overrides = {26: phf_ref_vm, 27: phf_ref_vm, 28: phf_ref_vm}
    if partial_jt_product_only:
        phf_overrides[24] = phf_ref_vm
    if partial_single_factory:
        phf_overrides[24] = phf_ref_vm
        phf_overrides[25] = phf_ref_vm
    _fill_jump_table(
        buf,
        table_vm=phf_tbl_vm,
        base_vm=phf_base,
        index_base=0,
        max_index=48,
        default_target=phf_unk_vm,
        overrides=phf_overrides,
    )

    # --- Factory 2: getDSPGraphMode (0x1500) ---
    mode_legacy_vm = 0x1520
    mode_ref_vm = 0x1560
    mode_unk_vm = 0x1570
    mode_tbl_vm = 0x3000
    struct.pack_into("<I", buf, get_mode_vm + 0x00, hva.PACIBSP_WORD)
    struct.pack_into("<I", buf, get_mode_vm + 0x04, hva.MOV_W1_0)
    struct.pack_into("<I", buf, get_mode_vm + 0x08, hva._encode_bl(get_mode_vm + 0x08, product_has_feature_vm))
    struct.pack_into("<I", buf, get_mode_vm + 0x0C, _encode_cbz_w(get_mode_vm + 0x0C, mode_legacy_vm, 0))
    mode_base = _emit_jump_table_dispatch(
        buf,
        dispatch_start=mode_legacy_vm,
        prod_reg=19,
        index_base=0,
        max_index=48,
        b_hi_target=mode_unk_vm,
        table_vm=mode_tbl_vm,
    )
    struct.pack_into("<I", buf, mode_ref_vm, hva.MOV_W0_1)
    _fill_jump_table(
        buf,
        table_vm=mode_tbl_vm,
        base_vm=mode_base,
        index_base=0,
        max_index=48,
        default_target=mode_unk_vm,
        overrides={26: mode_ref_vm, 27: mode_ref_vm, 28: mode_ref_vm},
    )

    # --- Factory 3: SpeakerSettingsFactory (0x1700) ---
    spk_legacy_vm = 0x1720
    spk_ref_vm = 0x1760
    spk_hi_vm = 0x1770
    spk_unk_vm = 0x1780
    spk_tbl_vm = 0x3100
    struct.pack_into("<I", buf, speaker_factory_vm + 0x00, hva.PACIBSP_WORD)
    struct.pack_into("<I", buf, speaker_factory_vm + 0x04, hva.MOV_W1_0)
    struct.pack_into("<I", buf, speaker_factory_vm + 0x08, hva._encode_bl(speaker_factory_vm + 0x08, product_has_feature_vm))
    struct.pack_into("<I", buf, speaker_factory_vm + 0x0C, _encode_cbz_w(speaker_factory_vm + 0x0C, spk_legacy_vm, 0))
    spk_base = _emit_jump_table_dispatch(
        buf,
        dispatch_start=spk_legacy_vm,
        prod_reg=19,
        index_base=0,
        max_index=48,
        b_hi_target=spk_hi_vm,
        table_vm=spk_tbl_vm,
    )
    struct.pack_into("<I", buf, spk_ref_vm, 0xD65F03C0)  # ret
    emit_str_xref(spk_unk_vm + 0x10, 8, hva.SPEAKER_FACTORY_CSTRING)
    _fill_jump_table(
        buf,
        table_vm=spk_tbl_vm,
        base_vm=spk_base,
        index_base=0,
        max_index=48,
        default_target=spk_unk_vm,
        overrides={27: spk_ref_vm, 28: spk_ref_vm},
    )

    # --- Factory 4: PlatformAttributes (0x1900) ---
    plat_vm = 0x1900
    plat_legacy_vm = 0x1920
    plat_ref_vm = 0x1960
    plat_unk_vm = 0x1980
    plat_tbl_vm = 0x3200
    struct.pack_into("<I", buf, plat_vm + 0x00, hva.PACIBSP_WORD)
    struct.pack_into("<I", buf, plat_vm + 0x04, hva.MOV_W1_0)
    struct.pack_into("<I", buf, plat_vm + 0x08, hva._encode_bl(plat_vm + 0x08, product_has_feature_vm))
    struct.pack_into("<I", buf, plat_vm + 0x0C, 0xAA0003F6)  # mov x22, x0 (matches 24B156 gap)
    struct.pack_into("<I", buf, plat_vm + 0x10, _encode_cbz_w(plat_vm + 0x10, plat_legacy_vm, 0))
    plat_base = _emit_jump_table_dispatch(
        buf,
        dispatch_start=plat_legacy_vm,
        prod_reg=24,
        index_base=0,
        max_index=48,
        b_hi_target=plat_unk_vm,
        table_vm=plat_tbl_vm,
    )
    struct.pack_into("<I", buf, plat_ref_vm, 0xD65F03C0)  # ret
    emit_str_xref(plat_unk_vm + 0x20, 1, hva.PLATFORM_ATTR_CSTRING)
    _fill_jump_table(
        buf,
        table_vm=plat_tbl_vm,
        base_vm=plat_base,
        index_base=0,
        max_index=48,
        default_target=plat_unk_vm,
        overrides={26: plat_ref_vm, 27: plat_ref_vm, 28: plat_ref_vm},
    )

    # --- Factory 5: RoutingHandlersFactory (0x1B00) ---
    rh_vm = 0x1B00
    rh_legacy_vm = 0x1B20
    rh_ref_vm = 0x1B60
    rh_hi_vm = 0x1B70
    rh_unk_vm = 0x1B80
    rh_tbl_vm = 0x3300
    struct.pack_into("<I", buf, rh_vm + 0x00, hva.PACIBSP_WORD)
    struct.pack_into("<I", buf, rh_vm + 0x04, hva.MOV_W1_0)
    struct.pack_into("<I", buf, rh_vm + 0x08, hva._encode_bl(rh_vm + 0x08, product_has_feature_vm))
    struct.pack_into("<I", buf, rh_vm + 0x0C, _encode_cbz_w(rh_vm + 0x0C, rh_legacy_vm, 0))
    rh_base = _emit_jump_table_dispatch(
        buf,
        dispatch_start=rh_legacy_vm,
        prod_reg=23,
        index_base=9,
        max_index=40,
        b_hi_target=rh_hi_vm,
        table_vm=rh_tbl_vm,
    )
    struct.pack_into("<I", buf, rh_ref_vm, 0xD65F03C0)  # ret
    emit_str_xref(rh_unk_vm + 0x14, 3, hva.ROUTING_HANDLERS_OSLOG)
    _fill_jump_table(
        buf,
        table_vm=rh_tbl_vm,
        base_vm=rh_base,
        index_base=9,
        max_index=40,
        default_target=rh_unk_vm,
        overrides={26: rh_ref_vm, 27: rh_ref_vm, 28: rh_ref_vm},
    )

    # --- Factory 6: RoutingDatabaseFactory (0x1D00) + buildRDB_d42 (0x2500) + getBoardPrefix (0x2600) ---
    rdb_vm = 0x1D00
    rdb_legacy_vm = 0x1D20
    rdb_ref_vm = 0x1D60
    rdb_hi_vm = 0x1D70
    rdb_unk_vm = 0x1D80
    rdb_tbl_vm = 0x3400
    struct.pack_into("<I", buf, rdb_vm + 0x00, hva.PACIBSP_WORD)
    struct.pack_into("<I", buf, rdb_vm + 0x04, hva.MOV_W1_0)
    struct.pack_into("<I", buf, rdb_vm + 0x08, hva._encode_bl(rdb_vm + 0x08, product_has_feature_vm))
    struct.pack_into("<I", buf, rdb_vm + 0x0C, _encode_cbz_w(rdb_vm + 0x0C, rdb_legacy_vm, 0))
    rdb_base = _emit_jump_table_dispatch(
        buf,
        dispatch_start=rdb_legacy_vm,
        prod_reg=19,
        index_base=9,
        max_index=40,
        b_hi_target=rdb_hi_vm,
        table_vm=rdb_tbl_vm,
    )
    struct.pack_into("<I", buf, rdb_ref_vm + 0, hva.MOV_X0_SP)
    struct.pack_into("<I", buf, rdb_ref_vm + 4, hva._encode_bl(rdb_ref_vm + 4, build_rdb_d42_vm))
    struct.pack_into("<I", buf, rdb_ref_vm + 8, 0xD65F03C0)  # ret
    emit_str_xref(rdb_unk_vm + 0x14, 3, hva.ROUTING_DB_OSLOG)
    _fill_jump_table(
        buf,
        table_vm=rdb_tbl_vm,
        base_vm=rdb_base,
        index_base=9,
        max_index=40,
        default_target=rdb_unk_vm,
        overrides={27: rdb_ref_vm, 28: rdb_ref_vm + 0x0C},
    )

    # buildRDB_d42 (0x2500): prefix call site at 0x2510.
    struct.pack_into("<I", buf, build_rdb_d42_vm + 0x00, hva.PACIBSP_WORD)
    struct.pack_into("<I", buf, build_rdb_d42_vm + 0x10, hva._encode_sub_x_imm(0, 29, 0x38))
    struct.pack_into("<I", buf, build_rdb_d42_vm + 0x14, hva.MOV_W1_27)
    struct.pack_into("<I", buf, build_rdb_d42_vm + 0x18, hva._encode_bl(build_rdb_d42_vm + 0x18, get_board_prefix_vm))
    struct.pack_into("<I", buf, build_rdb_d42_vm + 0x1C, hva._encode_sub_x_imm(21, 29, 0x38))

    # getBoardPrefix (0x2600): sub=1, distinct non-default cases for 24, 25, 27.
    bp_tbl_vm = 0x3500
    bp_unk_vm = 0x2680
    bp_base = _emit_jump_table_dispatch(
        buf,
        dispatch_start=get_board_prefix_vm + 0x08,
        prod_reg=1,
        index_base=1,
        max_index=48,
        b_hi_target=bp_unk_vm,
        table_vm=bp_tbl_vm,
    )
    bp_overrides = {24: 0x2650, 25: 0x2660, 27: 0x2670}
    if tamper_board_prefix_missing_25:
        bp_overrides[25] = bp_unk_vm
    _fill_jump_table(
        buf,
        table_vm=bp_tbl_vm,
        base_vm=bp_base,
        index_base=1,
        max_index=48,
        default_target=bp_unk_vm,
        overrides=bp_overrides,
    )

    # --- Factory 7: TransducerDB (0x1F00) — copy p=26 (distinct from p=27!) ---
    tdb_vm = 0x1F00
    tdb_legacy_vm = 0x1F40
    tdb_ref26_vm = 0x1F80
    tdb_ref27_vm = 0x1F90
    tdb_hi_vm = 0x1FA0
    tdb_unk_vm = 0x1FB0
    tdb_tbl_vm = 0x3600
    struct.pack_into("<I", buf, tdb_vm + 0x00, hva.PACIBSP_WORD)
    struct.pack_into("<I", buf, tdb_vm + 0x04, hva.MOV_W1_0)
    struct.pack_into("<I", buf, tdb_vm + 0x08, hva._encode_bl(tdb_vm + 0x08, product_has_feature_vm))
    struct.pack_into("<I", buf, tdb_vm + 0x0C, 0xAA0003F3)  # mov x19, x0
    struct.pack_into("<I", buf, tdb_vm + 0x10, hva._encode_bl(tdb_vm + 0x10, get_product_vm))
    struct.pack_into("<I", buf, tdb_vm + 0x14, _encode_cbz_w(tdb_vm + 0x14, tdb_legacy_vm, 19))
    emit_str_xref(tdb_vm + 0x24, 3, hva.TRANSDUCER_DB_OSLOG)  # first branch xref
    tdb_base = _emit_jump_table_dispatch(
        buf,
        dispatch_start=tdb_legacy_vm,
        prod_reg=0,
        index_base=9,
        max_index=40,
        b_hi_target=tdb_hi_vm,
        table_vm=tdb_tbl_vm,
    )
    struct.pack_into("<I", buf, tdb_ref26_vm, 0xD65F03C0)  # ret
    struct.pack_into("<I", buf, tdb_ref27_vm, 0xD65F03C0)  # ret
    emit_str_xref(tdb_unk_vm + 0x14, 3, hva.TRANSDUCER_DB_OSLOG)  # legacy branch xref
    _fill_jump_table(
        buf,
        table_vm=tdb_tbl_vm,
        base_vm=tdb_base,
        index_base=9,
        max_index=40,
        default_target=tdb_unk_vm,
        overrides={
            26: tdb_ref26_vm,
            27: tdb_ref26_vm if tamper_transducer_p26_eq_p27 else tdb_ref27_vm,
            28: tdb_ref27_vm,
        },
    )

    # --- Factory 8: ActuatorSettingsFactory (0x2100) ---
    act_vm = 0x2100
    act_legacy_vm = 0x2120
    act_err_vm = 0x2180
    struct.pack_into("<I", buf, act_vm + 0x00, hva.PACIBSP_WORD)
    struct.pack_into("<I", buf, act_vm + 0x04, hva.MOV_W1_0)
    struct.pack_into("<I", buf, act_vm + 0x08, hva._encode_bl(act_vm + 0x08, product_has_feature_vm))
    struct.pack_into("<I", buf, act_vm + 0x0C, _encode_cbz_w(act_vm + 0x0C, act_legacy_vm, 0))
    struct.pack_into("<I", buf, act_legacy_vm + 0x00, _encode_cmp_w_imm(19, 46))
    struct.pack_into("<I", buf, act_legacy_vm + 0x04, _encode_bcond(act_legacy_vm + 0x04, act_err_vm, 8))
    struct.pack_into("<I", buf, act_legacy_vm + 0x08, _encode_movz_w_imm(9, 1))
    struct.pack_into("<I", buf, act_legacy_vm + 0x0C, 0x9AC82129)  # lsl x9, x9, x8
    act_imm = 0x7D00 if tamper_actuator_mask else hva.ACTUATOR_MASK_LO_CLEAN
    struct.pack_into("<I", buf, act_legacy_vm + 0x10, hva._encode_movz_x_imm(10, act_imm, 16))
    struct.pack_into("<I", buf, act_legacy_vm + 0x14, _encode_movk_x_imm(10, 0x400F, 32))
    struct.pack_into("<I", buf, act_legacy_vm + 0x18, 0xEA0A013F)  # tst x9, x10
    struct.pack_into("<I", buf, act_legacy_vm + 0x1C, _encode_bcond(act_legacy_vm + 0x1C, act_err_vm, 0))
    emit_str_xref(act_err_vm + 0x10, 8, hva.ACTUATOR_FACTORY_CSTRING)

    # --- Factory 9: DeviceSettingsFactory built-in mic policy (0x2300) ---
    mic_vm = 0x2300
    mic_legacy_vm = 0x2320
    mic_ref_vm = 0x2360
    mic_unk_vm = 0x2380
    mic_tbl_vm = 0x3700
    struct.pack_into("<I", buf, mic_vm + 0x00, hva.PACIBSP_WORD)
    struct.pack_into("<I", buf, mic_vm + 0x04, hva.MOV_W1_0)
    struct.pack_into("<I", buf, mic_vm + 0x08, hva._encode_bl(mic_vm + 0x08, product_has_feature_vm))
    struct.pack_into("<I", buf, mic_vm + 0x0C, _encode_cbz_w(mic_vm + 0x0C, mic_legacy_vm, 0))
    mic_base = _emit_jump_table_dispatch(
        buf,
        dispatch_start=mic_legacy_vm,
        prod_reg=19,
        index_base=0,
        max_index=48,
        b_hi_target=mic_unk_vm,
        table_vm=mic_tbl_vm,
    )
    struct.pack_into("<I", buf, mic_ref_vm, 0xD65F03C0)  # ret
    emit_str_xref(mic_unk_vm + 0x14, 3, hva.DEVICE_SETTINGS_MIC_OSLOG)
    _fill_jump_table(
        buf,
        table_vm=mic_tbl_vm,
        base_vm=mic_base,
        index_base=0,
        max_index=48,
        default_target=mic_unk_vm,
        overrides={26: mic_ref_vm, 27: mic_ref_vm, 28: mic_ref_vm},
    )

    if prepatch_r5:
        cave_vm = 0x5000
        tramp = hva._build_trampoline(cave_vm, init_settings_vm, flag_vm, 0x1310, 0x1328)
        struct.pack_into(f"<{hva.TRAMPOLINE_WORDS}I", buf, cave_vm, *tramp)
        struct.pack_into("<2I", buf, 0x1308, hva._encode_b(0x1308, cave_vm), hva.NOP_WORD)
        if r5_dirty_prefix_padding:
            buf[cave_vm + hva.TRAMPOLINE_BYTES] = 0xFF

    if not zero_padding:
        for i in range(0x5000, text_seg_size):
            buf[i] = 0xAA

    return bytes(buf)


class HybridVirtualAudioFixTests(unittest.TestCase):
    def test_synthetic_audit_patch_and_idempotency(self) -> None:
        with tempfile.TemporaryDirectory(prefix="l8-va-test-") as tmp:
            src = Path(tmp) / "VirtualAudio"
            dst = Path(tmp) / "VirtualAudio.patched"
            clean_bytes = _build_synthetic_va()
            src.write_bytes(clean_bytes)

            audit = hva.audit_virtualaudio(src)
            self.assertEqual(audit["status"], "needs_patch")
            self.assertEqual(audit["telemetryState"], "needs_patch")
            self.assertEqual(audit["a12State"], "needs_patch")
            self.assertEqual(audit["enableSiteVm"], "0x1308")
            self.assertEqual(audit["telemetryFlagVm"], "0x7148")
            self.assertEqual(audit["productHasFeatureVm"], "0x4000")
            self.assertEqual(audit["speakerSettingsFactoryVm"], "0x1700")
            self.assertEqual(audit["routingDatabaseBuilderVm"], "0x2500")
            self.assertEqual(audit["getBoardPrefixVm"], "0x2600")
            self.assertEqual(audit["prefixSiteVm"], "0x2510")
            self.assertEqual(audit["actuatorMaskVm"], "0x2130")
            self.assertEqual(len(audit["jumpTables"]), 8)

            check_rep = hva.patch_virtualaudio(src, dst, check_only=True, resign=False)
            self.assertEqual(check_rep["status"], "needs_patch")
            self.assertEqual(check_rep["caveVm"], "0x5000")
            self.assertEqual(check_rep["prefixCaveVm"], "0x5028")
            self.assertTrue(check_rep["checkOnly"])
            self.assertFalse(dst.exists())

            rep = hva.patch_virtualaudio(src, dst, resign=False)
            self.assertEqual(rep["status"], "patched")
            self.assertEqual(rep["telemetryState"], "already_patched")
            self.assertEqual(rep["a12State"], "already_patched")
            self.assertEqual(rep["caveVm"], "0x5000")
            self.assertEqual(rep["prefixCaveVm"], "0x5028")
            self.assertNotEqual(rep["sha256"], rep["priorSha256"])

            patched_bytes = dst.read_bytes()

            # Telemetry trampoline at 0x5000..0x5028.
            site_w0, site_w1 = struct.unpack_from("<2I", patched_bytes, 0x1308)
            self.assertEqual(hva._decode_b(0x1308, site_w0), 0x5000)
            self.assertEqual(site_w1, hva.NOP_WORD)
            cave_words = struct.unpack_from(f"<{hva.TRAMPOLINE_WORDS}I", patched_bytes, 0x5000)
            self.assertEqual(cave_words[0], hva.CMP_W0_3)
            self.assertEqual(cave_words[1], hva.B_NE_PLUS_8)
            self.assertEqual(hva._decode_b(0x5008, cave_words[2]), 0x1310)
            self.assertEqual(hva._decode_bl(0x500C, cave_words[3]), 0x1040)
            self.assertEqual(hva._decode_adrp(0x5010, cave_words[4]), (8, 0x7000))
            self.assertEqual(hva._decode_ldr_w_uimm(cave_words[5]), (8, 8, 0x148))
            self.assertEqual(cave_words[6], hva.CMP_W8_1)
            self.assertEqual(cave_words[7], hva.B_NE_PLUS_8)
            self.assertEqual(hva._decode_b(0x5020, cave_words[8]), 0x1310)
            self.assertEqual(hva._decode_b(0x5024, cave_words[9]), 0x1328)

            # buildRDB_d42 dynamic getBoardPrefix cave at 0x5028..0x5038.
            ps_w0, ps_w1 = struct.unpack_from("<2I", patched_bytes, 0x2510)
            self.assertEqual(hva._decode_b(0x2510, ps_w0), 0x5028)
            self.assertEqual(ps_w1, hva.NOP_WORD)
            pc_words = struct.unpack_from(f"<{hva.PREFIX_CAVE_WORDS}I", patched_bytes, 0x5028)
            self.assertEqual(hva._decode_bl(0x5028, pc_words[0]), 0x1010)
            self.assertEqual(pc_words[1], hva.MOV_W1_W0)
            self.assertEqual(pc_words[2], hva._encode_sub_x_imm(0, 29, 0x38))
            self.assertEqual(hva._decode_b(0x5034, pc_words[3]), 0x2518)

            # ActuatorSettingsFactory bitmask at 0x2130.
            self.assertEqual(
                struct.unpack_from("<I", patched_bytes, 0x2130)[0],
                hva._encode_movz_x_imm(10, hva.ACTUATOR_MASK_LO_PATCHED, 16),
            )

            # All 8 jump tables updated for 24/25 while preserving 26/27/28 untouched.
            for jt in rep["jumpTables"]:
                tbl_vm = int(jt["tableVm"], 16)
                idx_base = jt["indexBase"]
                ref_p = jt["refProduct"]
                ref_rel = struct.unpack_from("<i", patched_bytes, tbl_vm + (ref_p - idx_base) * 4)[0]
                for p in (24, 25):
                    got_rel = struct.unpack_from("<i", patched_bytes, tbl_vm + (p - idx_base) * 4)[0]
                    self.assertEqual(got_rel, ref_rel, msg=f"{jt['name']} p={p}")
                for preserved_p in (26, 27, 28):
                    off = tbl_vm + (preserved_p - idx_base) * 4
                    self.assertEqual(
                        patched_bytes[off : off + 4],
                        clean_bytes[off : off + 4],
                        msg=f"{jt['name']} preserved p={preserved_p}",
                    )
                if jt["name"] == "TransducerDB":
                    self.assertEqual(ref_p, 26)
                else:
                    self.assertEqual(ref_p, 27)

            # Re-auditing and re-patching must be idempotent.
            audit2 = hva.audit_virtualaudio(dst)
            self.assertEqual(audit2["status"], "already_patched")
            dst2 = Path(tmp) / "VirtualAudio.patched2"
            rep2 = hva.patch_virtualaudio(dst, dst2, resign=False)
            self.assertEqual(rep2["status"], "already_patched")
            self.assertEqual(dst2.read_bytes(), patched_bytes)

    def test_synthetic_round5_upgrade_matches_clean_patch(self) -> None:
        with tempfile.TemporaryDirectory(prefix="l8-va-r5up-") as tmp:
            t = Path(tmp)
            clean_src = t / "clean"
            r5_src = t / "r5"
            out_clean = t / "out_clean"
            out_r5 = t / "out_r5"

            clean_src.write_bytes(_build_synthetic_va())
            r5_src.write_bytes(_build_synthetic_va(prepatch_r5=True))

            audit_r5 = hva.audit_virtualaudio(r5_src)
            self.assertEqual(audit_r5["status"], "needs_patch")
            self.assertEqual(audit_r5["telemetryState"], "already_patched")
            self.assertEqual(audit_r5["a12State"], "needs_patch")
            self.assertEqual(audit_r5["caveVm"], "0x5000")
            self.assertIsNone(audit_r5["prefixCaveVm"])

            chk = hva.patch_virtualaudio(r5_src, out_r5, check_only=True, resign=False)
            self.assertEqual(chk["status"], "needs_patch")
            self.assertEqual(chk["caveVm"], "0x5000")
            self.assertEqual(chk["prefixCaveVm"], "0x5028")
            self.assertFalse(out_r5.exists())

            hva.patch_virtualaudio(clean_src, out_clean, resign=False)
            rep_up = hva.patch_virtualaudio(r5_src, out_r5, resign=False)
            self.assertEqual(rep_up["status"], "patched")
            self.assertEqual(out_r5.read_bytes(), out_clean.read_bytes())

            # Dirty padding immediately after Round 5 trampoline must fail closed (even in --check).
            dirty = t / "r5_dirty"
            dirty.write_bytes(_build_synthetic_va(prepatch_r5=True, r5_dirty_prefix_padding=True))
            with self.assertRaises(hva.VirtualAudioFixError):
                hva.patch_virtualaudio(dirty, t / "out_dirty", check_only=True, resign=False)
            with self.assertRaises(hva.VirtualAudioFixError):
                hva.patch_virtualaudio(dirty, t / "out_dirty", check_only=False, resign=False)

    def test_negative_guards_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="l8-va-neg-") as tmp:
            t = Path(tmp)
            dst = t / "out"

            # Missing assertion string -> not_applicable in audit; fail-closed unless allowed.
            no_assert = t / "no_assert"
            no_assert.write_bytes(_build_synthetic_va(include_assert_str=False))
            self.assertEqual(hva.audit_virtualaudio(no_assert)["status"], "not_applicable")
            with self.assertRaises(hva.VirtualAudioFixError):
                hva.patch_virtualaudio(no_assert, dst, resign=False)
            self.assertEqual(
                hva.patch_virtualaudio(no_assert, dst, resign=False, allow_not_applicable=True)["status"],
                "not_applicable",
            )

            for name, kwargs in (
                ("duplicate_str", {"duplicate_str": True}),
                ("duplicate_enable_site", {"duplicate_enable_site": True}),
                ("no_zero_padding", {"zero_padding": False}),
                ("tampered_enable", {"tamper_enable": True}),
                ("partial_jt_product_only", {"partial_jt_product_only": True}),
                ("partial_single_factory", {"partial_single_factory": True}),
                ("tamper_actuator_mask", {"tamper_actuator_mask": True}),
                ("tamper_phf_bit0_set", {"tamper_phf_bit0_set": True}),
                ("tamper_transducer_p26_eq_p27", {"tamper_transducer_p26_eq_p27": True}),
                ("tamper_board_prefix_missing_25", {"tamper_board_prefix_missing_25": True}),
                ("omit_routing_db_oslog", {"omit_a12_string": hva.ROUTING_DB_OSLOG}),
                ("omit_actuator_cstring", {"omit_a12_string": hva.ACTUATOR_FACTORY_CSTRING}),
            ):
                src = t / name
                src.write_bytes(_build_synthetic_va(**kwargs))
                with self.assertRaises(hva.VirtualAudioFixError, msg=name):
                    hva.patch_virtualaudio(src, dst, resign=False)

            # Tampered telemetry trampoline byte fails closed.
            clean = t / "clean"
            clean_bytes = _build_synthetic_va()
            clean.write_bytes(clean_bytes)
            patched = t / "patched"
            hva.patch_virtualaudio(clean, patched, resign=False)

            raw_t = bytearray(patched.read_bytes())
            raw_t[0x5018] ^= 1
            tampered_t = t / "tampered_telemetry_cave"
            tampered_t.write_bytes(bytes(raw_t))
            with self.assertRaises(hva.VirtualAudioFixError):
                hva.audit_virtualaudio(tampered_t)

            # Tampered buildRDB_d42 prefix cave byte fails closed.
            raw_p = bytearray(patched.read_bytes())
            raw_p[0x502C] ^= 1
            tampered_p = t / "tampered_prefix_cave"
            tampered_p.write_bytes(bytes(raw_p))
            with self.assertRaises(hva.VirtualAudioFixError):
                hva.audit_virtualaudio(tampered_p)

            # A12 patched without telemetry trampoline fails closed.
            raw_mix = bytearray(patched.read_bytes())
            raw_mix[0x1308:0x1310] = clean_bytes[0x1308:0x1310]
            mixed = t / "a12_without_telemetry"
            mixed.write_bytes(bytes(raw_mix))
            with self.assertRaises(hva.VirtualAudioFixError):
                hva.audit_virtualaudio(mixed)

            # Symlink input rejected.
            sym = t / "sym"
            os.symlink(clean, sym)
            with self.assertRaises(hva.VirtualAudioFixError):
                hva.audit_virtualaudio(sym)

            # Fat header rejected.
            fat = t / "fat"
            fat.write_bytes(b"\xca\xfe\xba\xbe" + b"\x00" * 64)
            with self.assertRaises(hva.VirtualAudioFixError):
                hva.audit_virtualaudio(fat)

    @unittest.skipUnless(VA24_PATH.is_file(), "24B156 VirtualAudio input unavailable")
    def test_exact_24B156_virtualaudio_patch_and_sign(self) -> None:
        orig_bytes = VA24_PATH.read_bytes()
        audit = hva.audit_virtualaudio(VA24_PATH)
        self.assertEqual(audit["status"], "needs_patch")
        self.assertEqual(audit["telemetryState"], "needs_patch")
        self.assertEqual(audit["a12State"], "needs_patch")
        self.assertEqual(audit["enableSiteVm"], "0x31ea3c")
        self.assertEqual(audit["initSettingsVm"], "0x73c78")
        self.assertEqual(audit["telemetryFlagVm"], "0x784148")
        self.assertEqual(audit["enableTargetVm"], "0x31ea44")
        self.assertEqual(audit["fallbackTargetVm"], "0x31ea80")
        self.assertEqual(audit["productHasFeatureVm"], "0x56024c")
        self.assertEqual(audit["speakerSettingsFactoryVm"], "0x461d50")
        self.assertEqual(audit["routingDatabaseBuilderVm"], "0x41eb5c")
        self.assertEqual(audit["getBoardPrefixVm"], "0x32fb28")
        self.assertEqual(audit["prefixSiteVm"], "0x41eb84")
        self.assertEqual(audit["actuatorMaskVm"], "0x394da8")
        self.assertEqual(len(audit["jumpTables"]), 8)

        with tempfile.TemporaryDirectory(prefix="l8-va24-") as tmp:
            out = Path(tmp) / "VirtualAudio"
            rep = hva.patch_virtualaudio(VA24_PATH, out, resign=True)
            self.assertEqual(rep["status"], "patched")
            self.assertEqual(rep["identifier"], "com.apple.audio.CoreAudio.VirtualAudio")
            self.assertEqual(rep["caveVm"], "0x73e000")
            self.assertEqual(rep["prefixCaveVm"], "0x73e028")
            self.assertEqual(hva.audit_virtualaudio(out)["status"], "already_patched")
            self.assertEqual(
                hva.patch_virtualaudio(out, out, resign=True)["status"],
                "already_patched",
            )

            # Verify d421ap (p=27) and d431ap (p=28) jump-table entries were untouched.
            patched_bytes = out.read_bytes()
            for jt in rep["jumpTables"]:
                tbl_vm = int(jt["tableVm"], 16)
                idx_base = jt["indexBase"]
                for preserved_p in (26, 27, 28):
                    off = tbl_vm + (preserved_p - idx_base) * 4
                    self.assertEqual(
                        patched_bytes[off : off + 4],
                        orig_bytes[off : off + 4],
                        msg=f"24B156 {jt['name']} preserved p={preserved_p}",
                    )
                if jt["name"] == "TransducerDB":
                    self.assertEqual(jt["refProduct"], 26)
                else:
                    self.assertEqual(jt["refProduct"], 27)

            # Optional: if Round 5 binary is available, verify R5 -> R6 produces exact same signed binary.
            if VA24_R5_PATH is not None and VA24_R5_PATH.is_file():
                out_r5 = Path(tmp) / "VirtualAudio.from_r5"
                r5_audit = hva.audit_virtualaudio(VA24_R5_PATH)
                self.assertEqual(r5_audit["status"], "needs_patch")
                self.assertEqual(r5_audit["telemetryState"], "already_patched")
                self.assertEqual(r5_audit["a12State"], "needs_patch")
                rep_r5 = hva.patch_virtualaudio(VA24_R5_PATH, out_r5, resign=True)
                self.assertEqual(rep_r5["status"], "patched")
                self.assertEqual(rep_r5["sha256"], rep["sha256"])

    @unittest.skipUnless(VA22_PATH.is_file(), "22H390 VirtualAudio input unavailable")
    def test_exact_22H390_virtualaudio_fails_closed(self) -> None:
        # 22H390 shares the assertion string but uses the older binary predicate (no cmp w0, #3).
        with self.assertRaises(hva.VirtualAudioFixError):
            hva.audit_virtualaudio(VA22_PATH)


if __name__ == "__main__":
    unittest.main()
