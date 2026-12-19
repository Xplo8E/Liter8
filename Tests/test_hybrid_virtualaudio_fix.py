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

VA22_PATH = Path("/tmp/r5_audio_mnt22/Library/Audio/Plug-Ins/HAL/VirtualAudio.plugin/VirtualAudio")
VA24_PATH = Path("/tmp/r5_audio_mnt24/Library/Audio/Plug-Ins/HAL/VirtualAudio.plugin/VirtualAudio")


def _encode_adrp(pc: int, target_page: int, rd: int) -> int:
    delta = (target_page - (pc & ~0xFFF)) >> 12
    imm21 = delta & 0x1FFFFF
    return 0x90000000 | ((imm21 & 0x3) << 29) | (((imm21 >> 2) & 0x7FFFF) << 5) | rd


def _encode_add_imm(rd: int, rn: int, imm12: int) -> int:
    return 0x91000000 | ((imm12 & 0xFFF) << 10) | (rn << 5) | rd


def _encode_bcond(pc: int, target: int, cond: int) -> int:
    disp = target - pc
    assert disp % 4 == 0
    return 0x54000000 | (((disp // 4) & 0x7FFFF) << 5) | (cond & 0xF)


def _encode_tbnz_bit0(pc: int, target: int, rt: int) -> int:
    disp = target - pc
    assert disp % 4 == 0
    return 0x37000000 | (((disp // 4) & 0x3FFF) << 5) | (rt & 0x1F)


def _build_synthetic_va(
    *,
    include_assert_str: bool = True,
    duplicate_str: bool = False,
    duplicate_enable_site: bool = False,
    zero_padding: bool = True,
    tamper_enable: bool = False,
) -> bytes:
    """Build a minimal thin ARM64 Mach-O mirroring 24B156 VirtualAudio's structure."""
    text_seg_size = 0x4000
    data_size = 0x1000
    buf = bytearray(text_seg_size + data_size)

    text_sect_vm = 0x1000
    text_sect_sz = 0x1000
    cstr_sect_vm = 0x2000
    cstr_sect_sz = 0x0200

    # Mach-O header: 1 LC_SEGMENT_64 (__TEXT) with 2 sections (__text, __cstring)
    cmdsize = 72 + 2 * 80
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
        2,
        0,
    )
    struct.pack_into(
        "<16s16sQQIIIIIIII",
        buf,
        32 + 72,
        b"__text",
        b"__TEXT",
        text_sect_vm,
        text_sect_sz,
        text_sect_vm,
        2,
        0,
        0,
        0x80000400,
        0,
        0,
        0,
    )
    struct.pack_into(
        "<16s16sQQIIIIIIII",
        buf,
        32 + 72 + 80,
        b"__cstring",
        b"__TEXT",
        cstr_sect_vm,
        cstr_sect_sz,
        cstr_sect_vm,
        0,
        0,
        0,
        0x2,
        0,
        0,
        0,
    )

    if include_assert_str:
        s = hva.ASSERT_CSTRING + b"\x00"
        buf[cstr_sect_vm : cstr_sect_vm + len(s)] = s
        if duplicate_str:
            buf[cstr_sect_vm + 0x80 : cstr_sect_vm + 0x80 + len(s)] = s

    get_product_vm = 0x1010
    get_mode_vm = 0x1020
    init_settings_vm = 0x1030
    flag_vm = 0x4148
    struct.pack_into("<I", buf, get_product_vm, 0xD65F03C0)
    struct.pack_into("<I", buf, get_mode_vm, 0xD65F03C0)
    struct.pack_into("<I", buf, init_settings_vm, 0xD65F03C0)

    # Assert function around 0x1100..0x1180.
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
    struct.pack_into("<I", buf, 0x1160, _encode_adrp(0x1160, cstr_sect_vm & ~0xFFF, 1))
    struct.pack_into("<I", buf, 0x1164, _encode_add_imm(1, 1, cstr_sect_vm & 0xFFF))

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

    if not zero_padding:
        for i in range(0x2200, text_seg_size):
            buf[i] = 0xAA

    return bytes(buf)


class HybridVirtualAudioFixTests(unittest.TestCase):
    def test_synthetic_audit_patch_and_idempotency(self) -> None:
        with tempfile.TemporaryDirectory(prefix="l8-va-test-") as tmp:
            src = Path(tmp) / "VirtualAudio"
            dst = Path(tmp) / "VirtualAudio.patched"
            src.write_bytes(_build_synthetic_va())

            audit = hva.audit_virtualaudio(src)
            self.assertEqual(audit["status"], "needs_patch")
            self.assertEqual(audit["enableSiteVm"], "0x1308")
            self.assertEqual(audit["telemetryFlagVm"], "0x4148")

            check_rep = hva.patch_virtualaudio(src, dst, check_only=True, resign=False)
            self.assertEqual(check_rep["status"], "needs_patch")
            self.assertTrue(check_rep["checkOnly"])
            self.assertFalse(dst.exists())

            rep = hva.patch_virtualaudio(src, dst, resign=False)
            self.assertEqual(rep["status"], "patched")
            self.assertEqual(rep["caveVm"], "0x3000")
            self.assertNotEqual(rep["sha256"], rep["priorSha256"])

            patched_bytes = dst.read_bytes()
            site_w0, site_w1 = struct.unpack_from("<2I", patched_bytes, 0x1308)
            self.assertEqual(hva._decode_b(0x1308, site_w0), 0x3000)
            self.assertEqual(site_w1, hva.NOP_WORD)
            cave_words = struct.unpack_from(f"<{hva.TRAMPOLINE_WORDS}I", patched_bytes, 0x3000)
            self.assertEqual(cave_words[0], hva.CMP_W0_3)
            self.assertEqual(cave_words[1], hva.B_NE_PLUS_8)
            self.assertEqual(hva._decode_b(0x3008, cave_words[2]), 0x1310)
            self.assertEqual(hva._decode_bl(0x300C, cave_words[3]), 0x1030)
            self.assertEqual(hva._decode_adrp(0x3010, cave_words[4]), (8, 0x4000))
            self.assertEqual(hva._decode_ldr_w_uimm(cave_words[5]), (8, 8, 0x148))
            self.assertEqual(cave_words[6], hva.CMP_W8_1)
            self.assertEqual(cave_words[7], hva.B_NE_PLUS_8)
            self.assertEqual(hva._decode_b(0x3020, cave_words[8]), 0x1310)
            self.assertEqual(hva._decode_b(0x3024, cave_words[9]), 0x1328)

            # Re-auditing and re-patching must be idempotent.
            audit2 = hva.audit_virtualaudio(dst)
            self.assertEqual(audit2["status"], "already_patched")
            dst2 = Path(tmp) / "VirtualAudio.patched2"
            rep2 = hva.patch_virtualaudio(dst, dst2, resign=False)
            self.assertEqual(rep2["status"], "already_patched")
            self.assertEqual(dst2.read_bytes(), patched_bytes)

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
            ):
                src = t / name
                src.write_bytes(_build_synthetic_va(**kwargs))
                with self.assertRaises(hva.VirtualAudioFixError, msg=name):
                    hva.patch_virtualaudio(src, dst, resign=False)

            # Tampered trampoline byte fails closed.
            clean = t / "clean"
            clean.write_bytes(_build_synthetic_va())
            patched = t / "patched"
            hva.patch_virtualaudio(clean, patched, resign=False)
            raw = bytearray(patched.read_bytes())
            raw[0x3018] ^= 1
            tampered = t / "tampered_cave"
            tampered.write_bytes(bytes(raw))
            with self.assertRaises(hva.VirtualAudioFixError):
                hva.audit_virtualaudio(tampered)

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

    @unittest.skipUnless(VA24_PATH.is_file(), "24B156 VirtualAudio mount unavailable")
    def test_exact_24B156_virtualaudio_patch_and_sign(self) -> None:
        audit = hva.audit_virtualaudio(VA24_PATH)
        self.assertEqual(audit["status"], "needs_patch")
        self.assertEqual(audit["enableSiteVm"], "0x31ea3c")
        self.assertEqual(audit["initSettingsVm"], "0x73c78")
        self.assertEqual(audit["telemetryFlagVm"], "0x784148")
        self.assertEqual(audit["enableTargetVm"], "0x31ea44")
        self.assertEqual(audit["fallbackTargetVm"], "0x31ea80")

        with tempfile.TemporaryDirectory(prefix="l8-va24-") as tmp:
            out = Path(tmp) / "VirtualAudio"
            rep = hva.patch_virtualaudio(VA24_PATH, out, resign=True)
            self.assertEqual(rep["status"], "patched")
            self.assertEqual(rep["identifier"], "com.apple.audio.CoreAudio.VirtualAudio")
            self.assertEqual(rep["caveVm"], "0x73e000")
            self.assertEqual(hva.audit_virtualaudio(out)["status"], "already_patched")
            self.assertEqual(
                hva.patch_virtualaudio(out, out, resign=True)["status"],
                "already_patched",
            )

    @unittest.skipUnless(VA22_PATH.is_file(), "22H390 VirtualAudio mount unavailable")
    def test_exact_22H390_virtualaudio_fails_closed(self) -> None:
        # 22H390 shares the assertion string but uses the older binary predicate (no cmp w0, #3).
        with self.assertRaises(hva.VirtualAudioFixError):
            hva.audit_virtualaudio(VA22_PATH)


if __name__ == "__main__":
    unittest.main()
