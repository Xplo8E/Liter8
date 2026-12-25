#!/usr/bin/env python3
"""Audit, repair, and reconstruct iOS arm64/arm64e Mach-O binaries for dyld4.

Extracted dyld shared cache (DSC) binaries on iOS 18+ / 26+ / 27+ (for example
22H390 AGXMetalA12) carry four classes of DSC-coupled layout defects that cause
dyld4 to reject them when loaded standalone from /System:
  1. Non-monotonic or unaligned LC_SEGMENT_64 vmaddr/vmsize values
     (e.g. "segment '__AUTH' vm address out of order").
  2. Missing LC_DYLD_CHAINED_FIXUPS while data segments still hold raw DSC
     dyld_cache_slide_info5 pointers (internal rebases, external symbols,
     coalesced ObjC protocols, libobjc __OBJC_RO selectors, preopt caches).
  3. Out-of-__TEXT branch islands, external DSC GOT references in ADRP+LDR,
     __auth_stubs, __objc_stubs, __unwind_info personalities, and
     0xc000000f shared-cache-relative ObjC method lists.
  4. Stale LC_DYSYMTAB boundaries and missing/invalid LC_CODE_SIGNATURE.

Public API for standalone CLI use and Track E rootfs/bundle integration:
  - HybridMachOError (subclass of WorkflowError)
  - audit_macho(source) -> dict
  - audit_tree(root) -> list[dict]
  - fix_macho_segment_layout(source, output_path=None, *, page_size=0x4000, codesign=True) -> dict
  - reconstruct_dsc_macho(dsc_dir, image_path, output_path, *, extracted_macho=None, page_size=0x4000, codesign=True, identifier=None) -> dict
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass, field
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import struct
import subprocess
import tempfile
from typing import Any

try:
    from liter8_workflow import WorkflowError
except ImportError:  # pragma: no cover - direct invocation from outside scripts/
    class WorkflowError(RuntimeError):
        """Fallback error base when liter8_workflow is unavailable."""


class HybridMachOError(WorkflowError):
    """Fail-closed error raised when Mach-O auditing or rewriting cannot proceed."""


# Mach-O / dyld constants
MH_MAGIC_64 = 0xFEEDFACF
FAT_MAGIC = 0xCAFEBABE
FAT_CIGAM = 0xBEBAFECA
FAT_MAGIC_64 = 0xCAFEBABF
FAT_CIGAM_64 = 0xBFBAFECA

CPU_TYPE_ARM64 = 0x0100000C
CPU_SUBTYPE_ARM64E = 2

MH_EXECUTE = 2
MH_DYLIB = 6
MH_BUNDLE = 8

MH_TWOLEVEL = 0x00000080
MH_DYLIB_IN_CACHE = 0x80000000

LC_REQ_DYLD = 0x80000000
LC_SYMTAB = 0x2
LC_DYSYMTAB = 0xB
LC_LOAD_DYLIB = 0xC
LC_ID_DYLIB = 0xD
LC_LOAD_WEAK_DYLIB = 0x18 | LC_REQ_DYLD
LC_SEGMENT_64 = 0x19
LC_UUID = 0x1B
LC_CODE_SIGNATURE = 0x1D
LC_REEXPORT_DYLIB = 0x1F | LC_REQ_DYLD
LC_LAZY_LOAD_DYLIB = 0x20
LC_DYLD_INFO = 0x22
LC_DYLD_INFO_ONLY = 0x22 | LC_REQ_DYLD
LC_LOAD_UPWARD_DYLIB = 0x23 | LC_REQ_DYLD
LC_FUNCTION_STARTS = 0x26
LC_MAIN = 0x28 | LC_REQ_DYLD
LC_DATA_IN_CODE = 0x29
LC_DYLD_EXPORTS_TRIE = 0x33 | LC_REQ_DYLD
LC_DYLD_CHAINED_FIXUPS = 0x34 | LC_REQ_DYLD

SECTION_TYPE_MASK = 0x000000FF
S_ZEROFILL = 0x1
S_NON_LAZY_SYMBOL_POINTERS = 0x6
S_LAZY_SYMBOL_POINTERS = 0x7
S_SYMBOL_STUBS = 0x8
S_ATTR_PURE_INSTRUCTIONS = 0x80000000
S_ATTR_SOME_INSTRUCTIONS = 0x00000400

N_STAB = 0xE0
N_TYPE = 0x0E
N_UNDF = 0x00
N_SECT = 0x0E
N_EXT = 0x01
INDIRECT_SYMBOL_LOCAL = 0x80000000
INDIRECT_SYMBOL_ABS = 0x40000000

DYLD_CHAINED_PTR_START_NONE = 0xFFFF
DYLD_CHAINED_PTR_ARM64E = 1
DYLD_CHAINED_PTR_64 = 2
DYLD_CHAINED_PTR_64_OFFSET = 6
DYLD_CHAINED_PTR_ARM64E_USERLAND = 9
DYLD_CHAINED_PTR_ARM64E_USERLAND24 = 12
DYLD_CHAINED_IMPORT = 1
DYLD_CHAINED_IMPORT_ADDEND = 2

OBJC_METHOD_LIST_IS_SMALL = 0x80000000
OBJC_METHOD_LIST_DSC_DIRECT = 0x40000000
OBJC_METHOD_LIST_SMALL_STRIDE = 12

DEFAULT_PAGE_SIZE = 0x4000

CANONICAL_SEGMENT_ORDER = {
    "__PAGEZERO": 0,
    "__TEXT": 1,
    "__TEXT_EXEC": 2,
    "__DATA_CONST": 3,
    "__AUTH_CONST": 4,
    "__AUTH": 5,
    "__DATA": 6,
    "__DATA_DIRTY": 7,
    "__OBJC_RO": 8,
    "__OBJC_RW": 9,
    "__LINKEDIT": 99,
}

# ARM64 NOP/BRK words for stub tails
ARM64_BRK_1 = 0xD4200020
ARM64_BRAA_X16_X17 = 0xD71F0A11
ARM64_LDR_X16_X17 = 0xF9400230


def _align_up(value: int, alignment: int) -> int:
    if alignment <= 0 or (alignment & (alignment - 1)) != 0:
        raise ValueError(f"alignment must be a positive power of two, got {alignment}")
    return (value + alignment - 1) & ~(alignment - 1)


def _read_uleb128(buf: bytes | bytearray | memoryview, pos: int) -> tuple[int, int]:
    result = 0
    shift = 0
    while True:
        if pos >= len(buf):
            raise HybridMachOError("truncated ULEB128 value")
        byte = buf[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        if (byte & 0x80) == 0:
            return result, pos
        shift += 7
        if shift > 63:
            raise HybridMachOError("ULEB128 overflow")


def _write_uleb128(value: int) -> bytes:
    if value < 0:
        raise ValueError(f"ULEB128 value cannot be negative: {value}")
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def _cstr_at(buf: bytes | bytearray | memoryview, offset: int) -> str:
    if offset < 0 or offset >= len(buf):
        return ""
    end = bytes(buf[offset:offset + 4096]).find(b"\x00")
    raw = bytes(buf[offset:offset + end]) if end >= 0 else bytes(buf[offset:offset + 4096])
    return raw.decode("utf-8", "replace")


def _atomic_write_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp_path, 0o755)
        os.replace(tmp_path, path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


def _sign_adhoc(path: Path, identifier: str | None = None) -> None:
    codesign_bin = shutil.which("codesign") or "/usr/bin/codesign"
    if Path(codesign_bin).is_file():
        cmd = [codesign_bin, "--force", "--sign", "-"]
        if identifier:
            cmd.extend(["--identifier", identifier])
        cmd.append(str(path))
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if proc.returncode == 0:
            return
        detail = (proc.stderr or proc.stdout).strip()
        raise HybridMachOError(f"codesign failed for {path}: {detail}")
    ldid_bin = shutil.which("ldid")
    if ldid_bin:
        args = [ldid_bin, f"-I{identifier}" if identifier else "-S", str(path)]
        if identifier:
            args = [ldid_bin, "-S", f"-I{identifier}", str(path)]
        proc = subprocess.run(args, capture_output=True, text=True, check=False)
        if proc.returncode == 0:
            return
        raise HybridMachOError(f"ldid failed for {path}: {(proc.stderr or proc.stdout).strip()}")
    raise HybridMachOError("neither codesign nor ldid is available for ad-hoc signing")


@dataclass
class Section64:
    sectname: str
    segname: str
    addr: int
    size: int
    offset: int
    align: int
    reloff: int
    nreloc: int
    flags: int
    reserved1: int
    reserved2: int
    reserved3: int

    def pack(self) -> bytes:
        sn = self.sectname.encode("ascii")[:16].ljust(16, b"\x00")
        sg = self.segname.encode("ascii")[:16].ljust(16, b"\x00")
        return sn + sg + struct.pack(
            "<QQIIIIIIII",
            self.addr,
            self.size,
            self.offset,
            self.align,
            self.reloff,
            self.nreloc,
            self.flags,
            self.reserved1,
            self.reserved2,
            self.reserved3,
        )


@dataclass
class Segment64:
    segname: str
    vmaddr: int
    vmsize: int
    fileoff: int
    filesize: int
    maxprot: int
    initprot: int
    flags: int
    sections: list[Section64] = field(default_factory=list)

    def pack(self) -> bytes:
        nsects = len(self.sections)
        cmdsize = 72 + nsects * 80
        sg = self.segname.encode("ascii")[:16].ljust(16, b"\x00")
        head = struct.pack("<II", LC_SEGMENT_64, cmdsize) + sg + struct.pack(
            "<QQQQIIII",
            self.vmaddr,
            self.vmsize,
            self.fileoff,
            self.filesize,
            self.maxprot,
            self.initprot,
            nsects,
            self.flags,
        )
        return head + b"".join(sec.pack() for sec in self.sections)


@dataclass
class LoadCommand:
    cmd: int
    raw: bytes


@dataclass
class MachOFile:
    cputype: int
    cpusubtype: int
    filetype: int
    flags: int
    reserved: int
    segments: list[Segment64]
    commands: list[LoadCommand]

    def section(self, segname: str, sectname: str) -> Section64 | None:
        for seg in self.segments:
            if seg.segname == segname:
                for sec in seg.sections:
                    if sec.sectname == sectname:
                        return sec
        return None

    def segment(self, segname: str) -> Segment64 | None:
        for seg in self.segments:
            if seg.segname == segname:
                return seg
        return None

    def dependencies(self) -> list[tuple[int, str]]:
        out: list[tuple[int, str]] = []
        for lc in self.commands:
            if lc.cmd in (LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB, LC_LAZY_LOAD_DYLIB, LC_LOAD_UPWARD_DYLIB):
                if len(lc.raw) < 24:
                    raise HybridMachOError("truncated LC_LOAD_DYLIB command")
                name_off = struct.unpack_from("<I", lc.raw, 8)[0]
                if name_off >= len(lc.raw):
                    raise HybridMachOError("out-of-bounds dylib install name offset")
                name = lc.raw[name_off:].split(b"\x00", 1)[0].decode("utf-8", "replace")
                out.append((lc.cmd, name))
        return out


def _parse_macho(data: bytes | bytearray | memoryview, base: int = 0) -> MachOFile:
    if len(data) - base < 32:
        raise HybridMachOError("buffer too small for mach_header_64")
    magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags, reserved = struct.unpack_from(
        "<IIIIIIII", data, base
    )
    if magic != MH_MAGIC_64:
        raise HybridMachOError(f"unsupported Mach-O magic {magic:#x}; expected MH_MAGIC_64")
    if base + 32 + sizeofcmds > len(data):
        raise HybridMachOError(
            f"Mach-O load commands extend past EOF ({base + 32 + sizeofcmds} > {len(data)})"
        )
    pos = base + 32
    end = pos + sizeofcmds
    segments: list[Segment64] = []
    commands: list[LoadCommand] = []
    for _ in range(ncmds):
        if pos + 8 > end:
            raise HybridMachOError("truncated load command header")
        cmd, cmdsize = struct.unpack_from("<II", data, pos)
        if cmdsize < 8 or pos + cmdsize > end:
            raise HybridMachOError(f"invalid load command size {cmdsize} at {pos:#x}")
        raw = bytes(data[pos:pos + cmdsize])
        commands.append(LoadCommand(cmd=cmd, raw=raw))
        if cmd == LC_SEGMENT_64:
            if cmdsize < 72:
                raise HybridMachOError("truncated LC_SEGMENT_64 command")
            segname = raw[8:24].split(b"\x00", 1)[0].decode("ascii", "replace")
            vmaddr, vmsize, fileoff, filesize, maxprot, initprot, nsects, sflags = struct.unpack_from(
                "<QQQQIIII", raw, 24
            )
            if 72 + nsects * 80 > cmdsize:
                raise HybridMachOError(f"segment {segname} section count exceeds cmdsize")
            sections: list[Section64] = []
            spos = 72
            for _ in range(nsects):
                sname = raw[spos:spos + 16].split(b"\x00", 1)[0].decode("ascii", "replace")
                sseg = raw[spos + 16:spos + 32].split(b"\x00", 1)[0].decode("ascii", "replace")
                sva, ssz, soff, salign, reloff, nreloc, secflags, r1, r2, r3 = struct.unpack_from(
                    "<QQIIIIIIII", raw, spos + 32
                )
                sections.append(
                    Section64(
                        sectname=sname,
                        segname=sseg,
                        addr=sva,
                        size=ssz,
                        offset=soff,
                        align=salign,
                        reloff=reloff,
                        nreloc=nreloc,
                        flags=secflags,
                        reserved1=r1,
                        reserved2=r2,
                        reserved3=r3,
                    )
                )
                spos += 80
            segments.append(
                Segment64(
                    segname=segname,
                    vmaddr=vmaddr,
                    vmsize=vmsize,
                    fileoff=fileoff,
                    filesize=filesize,
                    maxprot=maxprot,
                    initprot=initprot,
                    flags=sflags,
                    sections=sections,
                )
            )
        pos += cmdsize
    return MachOFile(
        cputype=cputype,
        cpusubtype=cpusubtype,
        filetype=filetype,
        flags=flags,
        reserved=reserved,
        segments=segments,
        commands=commands,
    )


def _load_bytes(source: bytes | bytearray | Path | str) -> tuple[bytes, str | None]:
    if isinstance(source, (bytes, bytearray)):
        return bytes(source), None
    path = Path(source)
    if not path.exists():
        raise HybridMachOError(f"Mach-O path does not exist: {path}")
    if path.is_symlink() or not stat.S_ISREG(path.lstat().st_mode):
        raise HybridMachOError(f"expected regular Mach-O file, not link or special file: {path}")
    return path.read_bytes(), str(path)


# ---------------------------------------------------------------------------
# ARM64 instruction decoding / encoding & CFG-aware ADRP relocation
# ---------------------------------------------------------------------------

def _decode_adrp(insn: int, pc: int) -> tuple[int, int] | None:
    if (insn & 0x9F000000) != 0x90000000:
        return None
    rd = insn & 0x1F
    imm = (((insn >> 5) & 0x7FFFF) << 2) | ((insn >> 29) & 3)
    if imm & 0x100000:
        imm -= 0x200000
    return rd, (pc & ~0xFFF) + (imm << 12)


def _encode_adrp(rd: int, pc: int, target_page: int) -> int:
    if (target_page & 0xFFF) != 0:
        raise HybridMachOError(f"ADRP target page {target_page:#x} is not 4 KiB aligned")
    delta_pages = (target_page - (pc & ~0xFFF)) >> 12
    if delta_pages < -(1 << 20) or delta_pages >= (1 << 20):
        raise HybridMachOError(
            f"ADRP target {target_page:#x} out of +/-4 GiB range from PC {pc:#x}"
        )
    imm21 = delta_pages & 0x1FFFFF
    immlo = imm21 & 0x3
    immhi = (imm21 >> 2) & 0x7FFFF
    return 0x90000000 | (immlo << 29) | (immhi << 5) | (rd & 0x1F)


def _encode_branch26(is_link: bool, pc: int, target: int) -> int:
    if (target & 3) != 0 or (pc & 3) != 0:
        raise HybridMachOError(f"unaligned branch pc={pc:#x} target={target:#x}")
    delta_words = (target - pc) >> 2
    if delta_words < -(1 << 25) or delta_words >= (1 << 25):
        raise HybridMachOError(f"B/BL target {target:#x} out of +/-128 MiB range from {pc:#x}")
    opcode = 0x94000000 if is_link else 0x14000000
    return opcode | (delta_words & 0x03FFFFFF)


def _encode_add_imm12(rd: int, rn: int, imm12: int) -> int:
    if imm12 < 0 or imm12 > 0xFFF:
        raise HybridMachOError(f"ADD imm12 out of range: {imm12:#x}")
    return 0x91000000 | ((imm12 & 0xFFF) << 10) | ((rn & 0x1F) << 5) | (rd & 0x1F)


def _parse_adrp_consumer(insn: int, rd: int) -> tuple[str, int, int, int | None] | None:
    """Decode ADD Xd, Xn, #imm12 or unsigned-offset LDR/STR Xt, [Xn, #imm]."""
    # ADD (64-bit immediate, shift == 0)
    if (insn & 0xFFC00000) == 0x91000000 and ((insn >> 5) & 0x1F) == rd:
        imm12 = (insn >> 10) & 0xFFF
        return ("ADD", 0, imm12, insn & 0x1F)
    # Unsigned-immediate load/store (bits[29:24] == 111001, bit 25 == 0, bit 24 == 1)
    if (insn & 0x3B000000) == 0x39000000 and ((insn >> 5) & 0x1F) == rd:
        size = (insn >> 30) & 3
        v = (insn >> 26) & 1
        opc = (insn >> 22) & 3
        if not v and size == 3 and opc == 2:  # PRFM
            return None
        scale = 4 if (v == 1 and size == 0 and (opc & 2)) else size
        imm12 = (insn >> 10) & 0xFFF
        dst_reg = (insn & 0x1F) if (not v and opc in (1, 2, 3)) else None
        return ("MEM", scale, imm12 << scale, dst_reg)
    return None


def _rewrite_adrp_consumer(insn: int, scale: int, page_off: int) -> int:
    step = 1 << scale
    if (page_off & (step - 1)) != 0:
        raise HybridMachOError(
            f"relocated ADRP consumer offset {page_off:#x} breaks {step}-byte alignment"
        )
    imm12 = page_off >> scale
    if imm12 < 0 or imm12 > 0xFFF:
        raise HybridMachOError(f"relocated ADRP consumer imm12 {imm12:#x} overflows 12 bits")
    return (insn & ~(0xFFF << 10)) | ((imm12 & 0xFFF) << 10)


def _writes_gpr_strict(w: int, rd: int) -> bool:
    if rd == 31:
        return False
    op0 = (w >> 25) & 0xF
    if (op0 & 0b1110) == 0b1000:  # Data processing (immediate)
        return (w & 0x1F) == rd
    if (op0 & 0b0111) == 0b0101:  # Data processing (register, incl. PAC/AUT)
        return (w & 0x1F) == rd
    if (op0 & 0b0111) == 0b0111:  # Scalar FP/SIMD -> GPR conversions
        if (w & 0x7F200000) == 0x1E200000 and ((w >> 16) & 7) != 7:
            return (w & 0x1F) == rd
        return False
    if (op0 & 0b0101) == 0b0100:  # Loads and stores
        v = (w >> 26) & 1
        top = (w >> 27) & 7
        if top == 5:  # LDP/STP
            if not v and ((w >> 22) & 1) and ((w & 0x1F) == rd or ((w >> 10) & 0x1F) == rd):
                return True
            if ((w >> 23) & 3) in (1, 3) and ((w >> 5) & 0x1F) == rd:
                return True
            return False
        if top == 3:  # LDR literal
            return (not v) and ((w & 0x1F) == rd)
        if top == 7:
            if (w & 0x3F200400) == 0x38200400:  # LDRAA / LDRAB
                return (w & 0x1F) == rd or (((w >> 11) & 1) != 0 and ((w >> 5) & 0x1F) == rd)
            if (w & 0x3B000000) == 0x39000000:  # Unsigned immediate
                opc = (w >> 22) & 3
                if not v and opc != 0 and not (((w >> 30) & 3) == 3 and opc == 2):
                    return (w & 0x1F) == rd
                return False
            if (w & 0x3B200C00) == 0x38200800:  # Register offset
                opc = (w >> 22) & 3
                if not v and opc != 0 and not (((w >> 30) & 3) == 3 and opc == 2):
                    return (w & 0x1F) == rd
                return False
            if (w & 0x3B200000) == 0x38000000:  # Unscaled / pre / post
                opc = (w >> 22) & 3
                if not v and opc != 0 and (w & 0x1F) == rd:
                    return True
                if ((w >> 10) & 3) in (1, 3) and ((w >> 5) & 0x1F) == rd:
                    return True
                return False
        if top == 1:  # Exclusives / atomics
            return (w & 0x1F) == rd
    if op0 in (0b1010, 0b1011) and (w & 0xFFF00000) == 0xD5300000:  # MRS
        return (w & 0x1F) == rd
    return False


def _find_switch_targets(
    buf: bytes | bytearray, text_off: int, text_end: int, text_va: int, br_off: int
) -> list[int]:
    tbl_va = base_va = None
    for k in range(1, 10):
        o = br_off - k * 4
        if o < text_off:
            break
        w = struct.unpack_from("<I", buf, o)[0]
        pc = text_va + (o - text_off)
        if (w & 0x9F000000) == 0x10000000 and base_va is None:
            imm = (((w >> 5) & 0x7FFFF) << 2) | ((w >> 29) & 3)
            if imm & 0x100000:
                imm -= 0x200000
            base_va = pc + imm
        elif (w & 0xFFC00000) == 0x91000000 and tbl_va is None:
            rn = (w >> 5) & 0x1F
            imm12 = (w >> 10) & 0xFFF
            for j in range(k + 1, k + 6):
                o2 = br_off - j * 4
                if o2 < text_off:
                    break
                w2 = struct.unpack_from("<I", buf, o2)[0]
                adrp = _decode_adrp(w2, text_va + (o2 - text_off))
                if adrp is not None and adrp[0] == rn:
                    tbl_va = adrp[1] + imm12
                    break
    if not tbl_va or not base_va:
        return []
    text_va_end = text_va + (text_end - text_off)
    if not (text_va <= tbl_va < text_va_end):
        return []
    tbl_off = text_off + (tbl_va - text_va)
    targets: list[int] = []
    for i in range(512):
        if tbl_off + (i + 1) * 4 > text_end:
            break
        delta = struct.unpack_from("<i", buf, tbl_off + i * 4)[0]
        tgt = base_va + delta
        if not (text_va <= tgt < text_va_end) or (tgt & 3) != 0:
            break
        targets.append(text_off + (tgt - text_va))
    return targets


@dataclass
class AdrpConsumer:
    insn_off: int
    kind: str
    scale: int
    target_va: int


def _trace_adrp_consumers(
    buf: bytes | bytearray,
    text_off: int,
    text_end: int,
    text_va: int,
    adrp_off: int,
    *,
    local_seg_for_va: Any,
) -> tuple[int, int, list[AdrpConsumer]]:
    """Trace intra-procedural ARM64 CFG from an ADRP to all genuine consumer insns."""
    w0 = struct.unpack_from("<I", buf, adrp_off)[0]
    decoded = _decode_adrp(w0, text_va + (adrp_off - text_off))
    assert decoded is not None
    rd, page = decoded

    work: list[tuple[int, frozenset[int]]] = [(adrp_off + 4, frozenset({rd}))]
    seen: set[tuple[int, frozenset[int]]] = set()
    seen_consumer_offs: set[int] = set()
    block_consumers: list[list[AdrpConsumer]] = []

    while work:
        cur, regs = work.pop()
        cur_block: list[AdrpConsumer] = []
        steps = 0
        while text_off <= cur < text_end and steps < 250 and regs:
            state = (cur, regs)
            if state in seen or cur == adrp_off:
                break
            seen.add(state)
            w = struct.unpack_from("<I", buf, cur)[0]

            # Track 64-bit register copies: MOV Xd, Xm  (ORR Xd, XZR, Xm)
            if (w & 0xFFE0FFE0) == 0xAA0003E0:
                dst = w & 0x1F
                rm = (w >> 16) & 0x1F
                if dst != 31:
                    if rm in regs:
                        regs = regs | {dst}
                    elif dst in regs:
                        regs = regs - {dst}
                cur += 4
                steps += 1
                continue

            matched = False
            for r in tuple(regs):
                c = _parse_adrp_consumer(w, r)
                if c is not None:
                    kind, scale, boff, dreg = c
                    if cur not in seen_consumer_offs:
                        seen_consumer_offs.add(cur)
                        cur_block.append(AdrpConsumer(cur, kind, scale, page + boff))
                    if dreg is not None and dreg in regs:
                        regs = regs - {dreg}
                    matched = True
                    break
            if not matched:
                killed = {r for r in regs if _writes_gpr_strict(w, r)}
                if killed:
                    regs = regs - killed
            if not regs:
                break
            # Direct/indirect calls clobber caller-saved registers x0..x18.
            if (
                (w & 0xFC000000) == 0x94000000
                or (w & 0xFFFFFC1F) == 0xD63F0000
                or (w & 0xFEFFF800) == 0xD73F0800
            ):
                regs = frozenset(r for r in regs if r >= 19)
                if not regs:
                    break
            if (w & 0xFC000000) == 0x14000000:
                imm26 = w & 0x03FFFFFF
                if imm26 & 0x02000000:
                    imm26 -= 0x04000000
                t = cur + imm26 * 4
                if text_off <= t < text_end:
                    work.append((t, regs))
                break
            if (w & 0xFF000010) == 0x54000000 or (w & 0x7E000000) == 0x34000000:
                imm19 = (w >> 5) & 0x7FFFF
                if imm19 & 0x40000:
                    imm19 -= 0x80000
                t = cur + imm19 * 4
                if text_off <= t < text_end:
                    work.append((t, regs))
            elif (w & 0x7E000000) == 0x36000000:
                imm14 = (w >> 5) & 0x3FFF
                if imm14 & 0x2000:
                    imm14 -= 0x4000
                t = cur + imm14 * 4
                if text_off <= t < text_end:
                    work.append((t, regs))
            elif (w & 0xFFFFFC1F) in (0xD65F03C0, 0xD65F0FFF):
                break
            elif (w & 0xFFE0FC1F) == 0xD61F0000:
                for st in _find_switch_targets(buf, text_off, text_end, text_va, cur):
                    work.append((st, regs))
                break
            cur += 4
            steps += 1
        if cur_block:
            block_consumers.append(cur_block)

    all_cons = [c for blk in block_consumers for c in blk]
    if len(all_cons) <= 1:
        return rd, page, all_cons

    # Prune infeasible CFG bleed across correlated branches:
    # An ADRP always addresses a single segment (or external DSC page). If the
    # immediate/local consumers land inside a local Mach-O segment S, any later
    # basic block that uses rd to access outside S (e.g. a re-bound object base
    # at small offset on a non-page-aligned segment start page) is CFG bleed.
    seg_hits = [local_seg_for_va(c.target_va) for c in all_cons]
    local_segs = [s for s in seg_hits if s is not None]
    if local_segs and any(s is None for s in seg_hits):
        primary_seg = local_segs[0]
        filtered: list[AdrpConsumer] = []
        for blk in block_consumers:
            blk_segs = {local_seg_for_va(c.target_va) for c in blk}
            if blk_segs == {primary_seg}:
                filtered.extend(blk)
        if filtered:
            return rd, page, filtered
    return rd, page, all_cons


# ---------------------------------------------------------------------------
# Chained fixups codec (DYLD_CHAINED_PTR_ARM64E_USERLAND24 & friends)
# ---------------------------------------------------------------------------

@dataclass
class ChainedImport:
    lib_ordinal: int  # signed int8 (-15..240)
    weak: bool
    name: str
    addend: int = 0


@dataclass
class ChainedFixupSite:
    seg_index: int
    seg_offset: int  # offset from start of segment
    bind: bool
    auth: bool
    # rebase fields
    target_offset: int = 0  # runtimeOffset = target_vmaddr - text_vmaddr
    high8: int = 0
    # bind fields
    import_index: int = 0
    addend: int = 0
    # auth fields
    diversity: int = 0
    addr_div: bool = False
    key: int = 0


def _decode_chained_fixups(
    data: bytes, macho: MachOFile
) -> tuple[int, int, list[ChainedImport], list[ChainedFixupSite]]:
    lc = next((c for c in macho.commands if c.cmd == LC_DYLD_CHAINED_FIXUPS), None)
    if lc is None:
        raise HybridMachOError("Mach-O lacks LC_DYLD_CHAINED_FIXUPS")
    dataoff, datasize = struct.unpack_from("<II", lc.raw, 8)
    if dataoff + datasize > len(data) or datasize < 28:
        raise HybridMachOError("LC_DYLD_CHAINED_FIXUPS payload out of bounds")
    (
        fixups_ver,
        starts_off,
        imports_off,
        syms_off,
        imports_cnt,
        imports_fmt,
        syms_fmt,
    ) = struct.unpack_from("<IIIIIII", data, dataoff)
    if fixups_ver != 0 or syms_fmt != 0:
        raise HybridMachOError(
            f"unsupported chained fixups header (ver={fixups_ver}, syms_fmt={syms_fmt})"
        )
    imports: list[ChainedImport] = []
    for i in range(imports_cnt):
        if imports_fmt == DYLD_CHAINED_IMPORT:
            word = struct.unpack_from("<I", data, dataoff + imports_off + i * 4)[0]
            lib_ord = word & 0xFF
            if lib_ord >= 0xF1:
                lib_ord -= 256
            weak = bool((word >> 8) & 1)
            name_off = word >> 9
            name = _cstr_at(data, dataoff + syms_off + name_off)
            imports.append(ChainedImport(lib_ord, weak, name, 0))
        elif imports_fmt == DYLD_CHAINED_IMPORT_ADDEND:
            word, addend = struct.unpack_from("<Ii", data, dataoff + imports_off + i * 8)
            lib_ord = word & 0xFF
            if lib_ord >= 0xF1:
                lib_ord -= 256
            weak = bool((word >> 8) & 1)
            name_off = word >> 9
            name = _cstr_at(data, dataoff + syms_off + name_off)
            imports.append(ChainedImport(lib_ord, weak, name, addend))
        else:
            raise HybridMachOError(f"unsupported chained imports_format={imports_fmt}")

    starts_base = dataoff + starts_off
    seg_cnt = struct.unpack_from("<I", data, starts_base)[0]
    seg_offs = struct.unpack_from(f"<{seg_cnt}I", data, starts_base + 4)
    pointer_format = DYLD_CHAINED_PTR_ARM64E_USERLAND24
    page_size = DEFAULT_PAGE_SIZE
    sites: list[ChainedFixupSite] = []

    for seg_idx, so in enumerate(seg_offs):
        if so == 0:
            continue
        if seg_idx >= len(macho.segments):
            raise HybridMachOError("chained starts seg_index out of bounds")
        seg = macho.segments[seg_idx]
        p = starts_base + so
        ssize, psize, pfmt, _seg_off, _max_vptr, pcnt = struct.unpack_from("<IHHQIH", data, p)
        pointer_format = pfmt
        page_size = psize
        if pfmt not in (
            DYLD_CHAINED_PTR_ARM64E_USERLAND24,
            DYLD_CHAINED_PTR_ARM64E_USERLAND,
            DYLD_CHAINED_PTR_ARM64E,
            DYLD_CHAINED_PTR_64_OFFSET,
            DYLD_CHAINED_PTR_64,
        ):
            raise HybridMachOError(f"unsupported chained pointer_format={pfmt}")
        pstarts = struct.unpack_from(f"<{pcnt}H", data, p + 22)
        stride = 4 if pfmt in (DYLD_CHAINED_PTR_64, DYLD_CHAINED_PTR_64_OFFSET) else 8
        for pg_idx, ps in enumerate(pstarts):
            if ps == DYLD_CHAINED_PTR_START_NONE:
                continue
            cur_seg_off = pg_idx * psize + ps
            while True:
                file_off = seg.fileoff + cur_seg_off
                if file_off + 8 > seg.fileoff + seg.filesize:
                    raise HybridMachOError(
                        f"chained pointer at {seg.segname}+{cur_seg_off:#x} exceeds filesize"
                    )
                q = struct.unpack_from("<Q", data, file_off)[0]
                if pfmt in (DYLD_CHAINED_PTR_64, DYLD_CHAINED_PTR_64_OFFSET):
                    nxt = (q >> 51) & 0xFFF
                    bind = bool((q >> 63) & 1)
                    if bind:
                        ord_idx = q & 0xFFFFFF
                        addend = (q >> 24) & 0xFF
                        sites.append(
                            ChainedFixupSite(
                                seg_index=seg_idx,
                                seg_offset=cur_seg_off,
                                bind=True,
                                auth=False,
                                import_index=ord_idx,
                                addend=addend,
                            )
                        )
                    else:
                        tgt = q & 0xFFFFFFFFF
                        if pfmt == DYLD_CHAINED_PTR_64:
                            tgt -= macho.segments[0].vmaddr if macho.segments[0].segname == "__TEXT" else 0
                        hi = (q >> 36) & 0xFF
                        sites.append(
                            ChainedFixupSite(
                                seg_index=seg_idx,
                                seg_offset=cur_seg_off,
                                bind=False,
                                auth=False,
                                target_offset=tgt,
                                high8=hi,
                            )
                        )
                else:
                    auth = bool((q >> 63) & 1)
                    bind = bool((q >> 62) & 1)
                    nxt = (q >> 51) & 0x7FF
                    userland24 = pfmt == DYLD_CHAINED_PTR_ARM64E_USERLAND24
                    if auth:
                        key = (q >> 49) & 3
                        adiv = bool((q >> 48) & 1)
                        div = (q >> 32) & 0xFFFF
                        if bind:
                            ord_idx = q & (0xFFFFFF if userland24 else 0xFFFF)
                            sites.append(
                                ChainedFixupSite(
                                    seg_index=seg_idx,
                                    seg_offset=cur_seg_off,
                                    bind=True,
                                    auth=True,
                                    import_index=ord_idx,
                                    diversity=div,
                                    addr_div=adiv,
                                    key=key,
                                )
                            )
                        else:
                            tgt = q & 0xFFFFFFFF
                            sites.append(
                                ChainedFixupSite(
                                    seg_index=seg_idx,
                                    seg_offset=cur_seg_off,
                                    bind=False,
                                    auth=True,
                                    target_offset=tgt,
                                    diversity=div,
                                    addr_div=adiv,
                                    key=key,
                                )
                            )
                    else:
                        if bind:
                            ord_idx = q & (0xFFFFFF if userland24 else 0xFFFF)
                            add_raw = (q >> 32) & 0x7FFFF
                            if add_raw & 0x40000:
                                add_raw -= 0x80000
                            sites.append(
                                ChainedFixupSite(
                                    seg_index=seg_idx,
                                    seg_offset=cur_seg_off,
                                    bind=True,
                                    auth=False,
                                    import_index=ord_idx,
                                    addend=add_raw,
                                )
                            )
                        else:
                            tgt = q & 0x7FFFFFFFFFF
                            if pfmt == DYLD_CHAINED_PTR_ARM64E:
                                text_seg = next(s for s in macho.segments if s.segname == "__TEXT")
                                tgt -= text_seg.vmaddr
                            hi = (q >> 43) & 0xFF
                            sites.append(
                                ChainedFixupSite(
                                    seg_index=seg_idx,
                                    seg_offset=cur_seg_off,
                                    bind=False,
                                    auth=False,
                                    target_offset=tgt,
                                    high8=hi,
                                )
                            )
                if nxt == 0:
                    break
                cur_seg_off += nxt * stride
    return pointer_format, page_size, imports, sites


def _encode_chained_fixups(
    buf: bytearray,
    segments: list[Segment64],
    text_vmaddr: int,
    imports: list[ChainedImport],
    sites: list[ChainedFixupSite],
    *,
    page_size: int = DEFAULT_PAGE_SIZE,
) -> bytes:
    """Write USERLAND24 chained pointers in-place into `buf` and build LC_DYLD_CHAINED_FIXUPS."""
    by_seg: dict[int, list[ChainedFixupSite]] = {}
    for s in sites:
        if (s.seg_offset & 7) != 0:
            raise HybridMachOError(
                f"chained fixup site {segments[s.seg_index].segname}+{s.seg_offset:#x} is not 8-byte aligned"
            )
        by_seg.setdefault(s.seg_index, []).append(s)

    need_import_addend = any(
        imp.addend != 0
        or (s.bind and s.auth and s.addend != 0)
        or (s.bind and not s.auth and (s.addend < -(1 << 18) or s.addend >= (1 << 18)))
        for imp in imports
        for s in ([x for x in sites if x.bind] if imp.addend == 0 else [])
    )
    if any(imp.addend != 0 for imp in imports) or any(
        s.bind and ((s.auth and s.addend != 0) or (not s.auth and (s.addend < -(1 << 18) or s.addend >= (1 << 18))))
        for s in sites
    ):
        need_import_addend = True

    if need_import_addend:
        # Fold site addends into imports per (import_index, addend) if needed
        remapped_imports: list[ChainedImport] = []
        import_key_map: dict[tuple[int, int], int] = {}
        for s in sites:
            if s.bind:
                orig = imports[s.import_index]
                total_add = orig.addend + s.addend
                key = (s.import_index, total_add)
                if key not in import_key_map:
                    import_key_map[key] = len(remapped_imports)
                    remapped_imports.append(
                        ChainedImport(orig.lib_ordinal, orig.weak, orig.name, total_add)
                    )
                s.import_index = import_key_map[key]
                s.addend = 0
        imports = remapped_imports
        imports_fmt = DYLD_CHAINED_IMPORT_ADDEND
    else:
        imports_fmt = DYLD_CHAINED_IMPORT

    seg_count = len(segments)
    seg_info_offsets = [0] * seg_count
    starts_pool = bytearray()
    header_dir_size = _align_up(4 + 4 * seg_count, 8)

    for seg_idx, seg in enumerate(segments):
        seg_sites = sorted(by_seg.get(seg_idx, ()), key=lambda x: x.seg_offset)
        if not seg_sites:
            continue
        by_page: dict[int, list[ChainedFixupSite]] = {}
        for s in seg_sites:
            if s.seg_offset < 0 or s.seg_offset + 8 > seg.filesize:
                raise HybridMachOError(
                    f"fixup offset {s.seg_offset:#x} out of bounds for {seg.segname} filesize={seg.filesize:#x}"
                )
            by_page.setdefault(s.seg_offset // page_size, []).append(s)
        page_count = max(by_page) + 1
        page_starts = [DYLD_CHAINED_PTR_START_NONE] * page_count
        for pg, pg_sites in by_page.items():
            page_starts[pg] = pg_sites[0].seg_offset % page_size
            for idx, s in enumerate(pg_sites):
                nxt = (
                    (pg_sites[idx + 1].seg_offset - s.seg_offset) // 8
                    if idx + 1 < len(pg_sites)
                    else 0
                )
                if nxt < 0 or nxt > 0x7FF:
                    raise HybridMachOError(f"chained pointer next={nxt} out of 11-bit range")
                if s.bind:
                    if s.import_index < 0 or s.import_index > 0xFFFFFF:
                        raise HybridMachOError(f"import ordinal {s.import_index} out of 24-bit range")
                    if s.auth:
                        word = (
                            (s.import_index & 0xFFFFFF)
                            | ((s.diversity & 0xFFFF) << 32)
                            | ((1 if s.addr_div else 0) << 48)
                            | ((s.key & 3) << 49)
                            | ((nxt & 0x7FF) << 51)
                            | (1 << 62)
                            | (1 << 63)
                        )
                    else:
                        word = (
                            (s.import_index & 0xFFFFFF)
                            | ((s.addend & 0x7FFFF) << 32)
                            | ((nxt & 0x7FF) << 51)
                            | (1 << 62)
                        )
                else:
                    if s.auth:
                        if s.target_offset < 0 or s.target_offset > 0xFFFFFFFF:
                            raise HybridMachOError(
                                f"auth rebase runtimeOffset {s.target_offset:#x} exceeds 32 bits"
                            )
                        word = (
                            (s.target_offset & 0xFFFFFFFF)
                            | ((s.diversity & 0xFFFF) << 32)
                            | ((1 if s.addr_div else 0) << 48)
                            | ((s.key & 3) << 49)
                            | ((nxt & 0x7FF) << 51)
                            | (1 << 63)
                        )
                    else:
                        if s.target_offset < 0 or s.target_offset >= (1 << 43):
                            raise HybridMachOError(
                                f"rebase runtimeOffset {s.target_offset:#x} exceeds 43 bits"
                            )
                        word = (
                            (s.target_offset & 0x7FFFFFFFFFF)
                            | ((s.high8 & 0xFF) << 43)
                            | ((nxt & 0x7FF) << 51)
                        )
                struct.pack_into("<Q", buf, seg.fileoff + s.seg_offset, word)

        seg_info_offsets[seg_idx] = header_dir_size + len(starts_pool)
        seg_hdr = struct.pack(
            "<IHHQIH",
            _align_up(22 + page_count * 2, 4),
            page_size,
            DYLD_CHAINED_PTR_ARM64E_USERLAND24,
            seg.vmaddr - text_vmaddr,
            0,
            page_count,
        )
        starts_pool.extend(seg_hdr)
        starts_pool.extend(struct.pack(f"<{page_count}H", *page_starts))
        while len(starts_pool) % 8 != 0:
            starts_pool.append(0)

    starts_blob = bytearray()
    starts_blob.extend(struct.pack("<I", seg_count))
    starts_blob.extend(struct.pack(f"<{seg_count}I", *seg_info_offsets))
    while len(starts_blob) < header_dir_size:
        starts_blob.append(0)
    starts_blob.extend(starts_pool)

    syms_blob = bytearray(b"\x00")
    sym_offsets: dict[str, int] = {}
    for imp in imports:
        if imp.name not in sym_offsets:
            sym_offsets[imp.name] = len(syms_blob)
            syms_blob.extend(imp.name.encode("utf-8") + b"\x00")

    imports_blob = bytearray()
    for imp in imports:
        lib_byte = imp.lib_ordinal & 0xFF
        name_off = sym_offsets[imp.name]
        if name_off >= (1 << 23):
            raise HybridMachOError(f"chained symbol string table offset {name_off:#x} exceeds 23 bits")
        word = lib_byte | ((1 if imp.weak else 0) << 8) | (name_off << 9)
        if imports_fmt == DYLD_CHAINED_IMPORT:
            imports_blob.extend(struct.pack("<I", word))
        else:
            imports_blob.extend(struct.pack("<Ii", word, imp.addend))

    starts_offset = 32  # 8-byte aligned past 28-byte header
    imports_offset = starts_offset + len(starts_blob)
    symbols_offset = imports_offset + len(imports_blob)
    header = struct.pack(
        "<IIIIIII",
        0,
        starts_offset,
        imports_offset,
        symbols_offset,
        len(imports),
        imports_fmt,
        0,
    )
    out = bytearray(header)
    out.extend(b"\x00" * (starts_offset - len(header)))
    out.extend(starts_blob)
    out.extend(imports_blob)
    out.extend(syms_blob)
    while len(out) % 8 != 0:
        out.append(0)
    return bytes(out)


# ---------------------------------------------------------------------------
# Exports trie codec
# ---------------------------------------------------------------------------

def _parse_exports_trie(
    trie_bytes: bytes, base_va: int = 0
) -> dict[str, tuple[Any, ...]]:
    if not trie_bytes:
        return {}
    out: dict[str, tuple[Any, ...]] = {}
    stack: list[tuple[int, str]] = [(0, "")]
    while stack:
        off, prefix = stack.pop()
        tsize, p = _read_uleb128(trie_bytes, off)
        if tsize:
            flags, p2 = _read_uleb128(trie_bytes, p)
            if flags & 0x8:  # REEXPORT
                ordinal, p2 = _read_uleb128(trie_bytes, p2)
                imp = trie_bytes[p2:].split(b"\x00", 1)[0].decode("utf-8", "replace")
                out[prefix] = ("REEXPORT", flags, ordinal, imp or prefix)
            elif (flags & 3) == 1:  # THREAD_LOCAL
                offset_val, _ = _read_uleb128(trie_bytes, p2)
                out[prefix] = ("TLV", flags, offset_val)
            elif flags & 0x10:  # STUB_AND_RESOLVER
                stub_off, p2 = _read_uleb128(trie_bytes, p2)
                res_off, _ = _read_uleb128(trie_bytes, p2)
                out[prefix] = ("STUB", flags, base_va + stub_off, base_va + res_off)
            else:
                off_val, _ = _read_uleb128(trie_bytes, p2)
                if (flags & 3) == 2:  # ABSOLUTE
                    out[prefix] = ("ABS", flags, off_val)
                else:
                    out[prefix] = ("VA", flags, base_va + off_val)
        p += tsize
        if p >= len(trie_bytes):
            continue
        nc = trie_bytes[p]
        p += 1
        for _ in range(nc):
            end = trie_bytes.index(0, p)
            edge = trie_bytes[p:end].decode("utf-8", "replace")
            p = end + 1
            child_off, p = _read_uleb128(trie_bytes, p)
            stack.append((child_off, prefix + edge))
    return out


class _TrieNode:
    __slots__ = ("terminal", "children", "offset")

    def __init__(self) -> None:
        self.terminal: bytes = b""
        self.children: list[tuple[bytes, _TrieNode]] = []
        self.offset: int = 0


def _build_exports_trie(entries: dict[str, tuple[Any, ...]], new_base_va: int) -> bytes:
    if not entries:
        return b""
    root = _TrieNode()
    for name, info in sorted(entries.items()):
        kind = info[0]
        flags = info[1]
        if kind == "REEXPORT":
            term = _write_uleb128(flags) + _write_uleb128(info[2]) + (
                info[3].encode("utf-8") if info[3] != name else b""
            ) + b"\x00"
        elif kind == "TLV":
            term = _write_uleb128(flags) + _write_uleb128(info[2])
        elif kind == "STUB":
            term = _write_uleb128(flags) + _write_uleb128(info[2] - new_base_va) + _write_uleb128(
                info[3] - new_base_va
            )
        elif kind == "ABS":
            term = _write_uleb128(flags) + _write_uleb128(info[2])
        else:  # VA
            term = _write_uleb128(flags) + _write_uleb128(info[2] - new_base_va)

        node = root
        rem = name.encode("utf-8")
        while rem:
            matched = False
            for idx, (edge, child) in enumerate(node.children):
                lcp = 0
                limit = min(len(rem), len(edge))
                while lcp < limit and rem[lcp] == edge[lcp]:
                    lcp += 1
                if lcp == 0:
                    continue
                if lcp == len(edge):
                    node = child
                    rem = rem[lcp:]
                else:
                    split = _TrieNode()
                    split.children.append((edge[lcp:], child))
                    node.children[idx] = (edge[:lcp], split)
                    node = split
                    rem = rem[lcp:]
                matched = True
                break
            if not matched:
                leaf = _TrieNode()
                node.children.append((rem, leaf))
                node = leaf
                rem = b""
        node.terminal = term

    # Post-order flatten with fixed-point offset convergence
    nodes: list[_TrieNode] = []
    stack: list[tuple[_TrieNode, bool]] = [(root, False)]
    while stack:
        n, visited = stack.pop()
        if visited:
            nodes.append(n)
            continue
        stack.append((n, True))
        for _, ch in reversed(n.children):
            stack.append((ch, False))
    nodes_preorder = list(reversed(nodes))

    for _ in range(32):
        changed = False
        cur_off = 0
        for n in nodes_preorder:
            if n.offset != cur_off:
                n.offset = cur_off
                changed = True
            tlen = len(n.terminal)
            size_hdr = _write_uleb128(tlen)
            sz = len(size_hdr) + tlen + 1
            for edge, ch in n.children:
                sz += len(edge) + 1 + len(_write_uleb128(ch.offset))
            cur_off += sz
        if not changed:
            break

    out = bytearray()
    for n in nodes_preorder:
        tlen = len(n.terminal)
        out.extend(_write_uleb128(tlen))
        out.extend(n.terminal)
        out.append(len(n.children))
        for edge, ch in n.children:
            out.extend(edge + b"\x00")
            out.extend(_write_uleb128(ch.offset))
    while len(out) % 8 != 0:
        out.append(0)
    return bytes(out)


# ---------------------------------------------------------------------------
# Audit
# ---------------------------------------------------------------------------

def audit_macho(
    source: bytes | bytearray | Path | str, *, page_size: int = DEFAULT_PAGE_SIZE
) -> dict[str, Any]:
    """Audit a standalone or extracted Mach-O for dyld4 structural issues."""
    data, path_str = _load_bytes(source)
    digest = hashlib.sha256(data).hexdigest()
    issues: list[str] = []

    if len(data) < 32:
        return {
            "path": path_str,
            "ok": False,
            "issues": ["file too small for Mach-O header"],
            "file_size": len(data),
            "sha256": digest,
        }

    magic = struct.unpack_from("<I", data, 0)[0]
    if magic != MH_MAGIC_64:
        return {
            "path": path_str,
            "ok": False,
            "issues": [f"unsupported magic {magic:#x}"],
            "file_size": len(data),
            "sha256": digest,
        }

    macho = _parse_macho(data)
    if (macho.flags & MH_DYLIB_IN_CACHE) != 0:
        issues.append("MH_DYLIB_IN_CACHE flag is set")

    prev_vm_end = None
    prev_file_end = None
    for idx, seg in enumerate(macho.segments):
        if seg.segname != "__PAGEZERO":
            if (seg.vmaddr % page_size) != 0:
                issues.append(
                    f"segment {seg.segname} vmaddr {seg.vmaddr:#x} not {page_size:#x}-aligned"
                )
            if (seg.vmsize % page_size) != 0:
                issues.append(
                    f"segment {seg.segname} vmsize {seg.vmsize:#x} not {page_size:#x}-aligned"
                )
            if (seg.fileoff % page_size) != 0:
                issues.append(
                    f"segment {seg.segname} fileoff {seg.fileoff:#x} not {page_size:#x}-aligned"
                )
            if seg.segname != "__LINKEDIT" and seg.filesize and (seg.filesize % page_size) != 0:
                issues.append(
                    f"segment {seg.segname} filesize {seg.filesize:#x} not {page_size:#x}-aligned"
                )
        if prev_vm_end is not None:
            if seg.vmaddr < prev_vm_end:
                issues.append(
                    f"segment '{seg.segname}' vmaddr {seg.vmaddr:#x} out of order (< {prev_vm_end:#x})"
                )
        prev_vm_end = seg.vmaddr + seg.vmsize
        if seg.filesize > 0:
            if seg.fileoff + seg.filesize > len(data):
                issues.append(f"segment '{seg.segname}' extends past EOF")
            if prev_file_end is not None and seg.fileoff < prev_file_end:
                issues.append(
                    f"segment '{seg.segname}' fileoff {seg.fileoff:#x} out of order (< {prev_file_end:#x})"
                )
            prev_file_end = seg.fileoff + seg.filesize
        if idx == 0 and macho.filetype in (MH_DYLIB, MH_BUNDLE) and seg.segname == "__TEXT" and seg.vmaddr != 0:
            issues.append(f"standalone dylib/bundle __TEXT vmaddr is {seg.vmaddr:#x} (expected 0x0)")

    # Fixups presence
    has_chained = any(c.cmd == LC_DYLD_CHAINED_FIXUPS for c in macho.commands)
    has_dyld_info = any(c.cmd in (LC_DYLD_INFO, LC_DYLD_INFO_ONLY) for c in macho.commands)
    if not has_chained and not has_dyld_info and len(macho.dependencies()) > 0:
        issues.append("missing LC_DYLD_CHAINED_FIXUPS / LC_DYLD_INFO")
    elif has_chained:
        try:
            _decode_chained_fixups(data, macho)
        except HybridMachOError as exc:
            issues.append(f"invalid LC_DYLD_CHAINED_FIXUPS: {exc}")

    # DYSYMTAB consistency
    sym_cmd = next((c for c in macho.commands if c.cmd == LC_SYMTAB), None)
    dy_cmd = next((c for c in macho.commands if c.cmd == LC_DYSYMTAB), None)
    if sym_cmd and dy_cmd:
        nsyms = struct.unpack_from("<I", sym_cmd.raw, 12)[0]
        ilocal, nlocal, iextdef, nextdef, iundef, nundef = struct.unpack_from("<6I", dy_cmd.raw, 8)
        if ilocal != 0 or iextdef != ilocal + nlocal or iundef != iextdef + nextdef or iundef + nundef > nsyms:
            issues.append(
                f"invalid LC_DYSYMTAB ranges (nlocal={nlocal}, iextdef={iextdef}, nextdef={nextdef}, iundef={iundef}, nundef={nundef}, nsyms={nsyms})"
            )

    # Code signature
    cs_cmd = next((c for c in macho.commands if c.cmd == LC_CODE_SIGNATURE), None)
    if cs_cmd is None:
        issues.append("missing LC_CODE_SIGNATURE")
    else:
        cs_off, cs_sz = struct.unpack_from("<II", cs_cmd.raw, 8)
        if cs_sz == 0 or cs_off + cs_sz > len(data):
            issues.append("LC_CODE_SIGNATURE out of bounds")

    # __TEXT branch bounds & DSC-relative ObjC method lists
    text_seg = macho.segment("__TEXT")
    text_sec = macho.section("__TEXT", "__text")
    if text_seg and text_sec and text_sec.offset + text_sec.size <= len(data):
        oob_branches = 0
        for off in range(text_sec.offset, text_sec.offset + text_sec.size, 4):
            w = struct.unpack_from("<I", data, off)[0]
            if (w & 0x7C000000) == 0x14000000:
                pc = text_sec.addr + (off - text_sec.offset)
                imm26 = w & 0x03FFFFFF
                if imm26 & 0x02000000:
                    imm26 -= 0x04000000
                tgt = pc + imm26 * 4
                if not (text_seg.vmaddr <= tgt < text_seg.vmaddr + text_seg.vmsize):
                    oob_branches += 1
        if oob_branches:
            issues.append(f"{oob_branches} __text B/BL branches target outside __TEXT")

    ml_sec = macho.section("__TEXT", "__objc_methlist")
    if ml_sec and ml_sec.offset + ml_sec.size <= len(data):
        p = ml_sec.offset
        ml_end = p + ml_sec.size
        dsc_ml_count = 0
        while p + 8 <= ml_end:
            ef, cnt = struct.unpack_from("<II", data, p)
            if ef == 0 and cnt == 0:
                p += 4
                continue
            if (ef & OBJC_METHOD_LIST_DSC_DIRECT) != 0:
                dsc_ml_count += 1
            stride = (ef & 0xFFFC) if (ef & OBJC_METHOD_LIST_IS_SMALL) else 24
            if stride == 0:
                break
            p += 8 + cnt * stride
            if p % 8 != 0 and p + 4 <= ml_end and struct.unpack_from("<I", data, p)[0] == 0:
                p += 4
        if dsc_ml_count:
            issues.append(
                f"{dsc_ml_count} __objc_methlist tables use DSC direct selector offsets (0x40000000)"
            )

    imginfo_sec = macho.section("__DATA_CONST", "__objc_imageinfo") or macho.section("__DATA", "__objc_imageinfo")
    if imginfo_sec and imginfo_sec.size >= 8 and imginfo_sec.offset + 8 <= len(data):
        _ver, img_flags = struct.unpack_from("<II", data, imginfo_sec.offset)
        if (img_flags & 0x08) != 0:
            issues.append(
                f"__objc_imageinfo flags {img_flags:#x} has OptimizedByDyld (0x8) bit set"
            )

    return {
        "path": path_str,
        "ok": len(issues) == 0,
        "issues": issues,
        "filetype": macho.filetype,
        "flags": macho.flags,
        "file_size": len(data),
        "sha256": digest,
        "has_chained_fixups": has_chained,
        "has_code_signature": cs_cmd is not None,
        "segments": [
            {
                "name": s.segname,
                "vmaddr": s.vmaddr,
                "vmsize": s.vmsize,
                "fileoff": s.fileoff,
                "filesize": s.filesize,
            }
            for s in macho.segments
        ],
    }


def audit_tree(root: Path | str, *, page_size: int = DEFAULT_PAGE_SIZE) -> list[dict[str, Any]]:
    """Recursively audit all regular MH_MAGIC_64 Mach-O files under `root`."""
    root_path = Path(root)
    if not root_path.exists():
        raise HybridMachOError(f"audit root does not exist: {root_path}")
    results: list[dict[str, Any]] = []
    candidates = [root_path] if root_path.is_file() else sorted(root_path.rglob("*"))
    for p in candidates:
        if p.is_symlink() or not p.is_file():
            continue
        with p.open("rb") as fh:
            head = fh.read(4)
        if len(head) < 4:
            continue
        magic = struct.unpack("<I", head)[0]
        if magic == MH_MAGIC_64:
            results.append(audit_macho(p, page_size=page_size))
    return results


# ---------------------------------------------------------------------------
# Pure standalone segment layout repair (reorder / 16K align / relocs)
# ---------------------------------------------------------------------------

def _canonical_seg_key(seg: Segment64, orig_idx: int) -> tuple[int, int]:
    return (CANONICAL_SEGMENT_ORDER.get(seg.segname, 50), orig_idx)


def _rewrite_unwind_personalities(
    buf: bytearray,
    unwind_sec: Section64 | None,
    old_text_va: int,
    new_text_va: int,
    translate_va: Any,
) -> None:
    if unwind_sec is None or unwind_sec.size < 28:
        return
    base = unwind_sec.offset
    ver, _, _, pers_off, pers_cnt = struct.unpack_from("<5I", buf, base)
    if ver != 1 or pers_cnt == 0:
        return
    for i in range(pers_cnt):
        pos = base + pers_off + i * 4
        rel = struct.unpack_from("<I", buf, pos)[0]
        if rel == 0:
            continue
        old_target = old_text_va + rel
        new_target = translate_va(old_target)
        new_rel = new_target - new_text_va
        if new_rel < 0 or new_rel > 0xFFFFFFFF:
            raise HybridMachOError(f"relocated __unwind_info personality {new_rel:#x} out of 32-bit range")
        struct.pack_into("<I", buf, pos, new_rel)


def _relocate_text_adrp_pairs(
    buf: bytearray,
    text_sec: Section64,
    old_text_va: int,
    new_text_va: int,
    old_seg_for_va: Any,
    translate_va: Any,
) -> int:
    count = 0
    t_off = text_sec.offset
    t_end = t_off + text_sec.size
    for off in range(t_off, t_end, 4):
        w = struct.unpack_from("<I", buf, off)[0]
        if (w & 0x9F000000) != 0x90000000:
            continue
        old_pc = old_text_va + (off - t_off) + (text_sec.addr - new_text_va)
        new_pc = text_sec.addr + (off - t_off)
        rd, _, consumers = _trace_adrp_consumers(
            buf,
            t_off,
            t_end,
            old_text_va + (text_sec.addr - new_text_va),
            off,
            local_seg_for_va=old_seg_for_va,
        )
        if not consumers:
            continue
        new_pages: set[int] = set()
        for c in consumers:
            new_tgt = translate_va(c.target_va)
            new_pages.add(new_tgt & ~0xFFF)
        if len(new_pages) != 1:
            raise HybridMachOError(
                f"ADRP at {off:#x} consumers span multiple 4 KiB pages after relocation: {[hex(p) for p in sorted(new_pages)]}"
            )
        new_page = next(iter(new_pages))
        struct.pack_into("<I", buf, off, _encode_adrp(rd, new_pc, new_page))
        for c in consumers:
            new_tgt = translate_va(c.target_va)
            orig_c = struct.unpack_from("<I", buf, c.insn_off)[0]
            struct.pack_into("<I", buf, c.insn_off, _rewrite_adrp_consumer(orig_c, c.scale, new_tgt & 0xFFF))
        count += 1
    return count


def _relocate_small_methlists(
    buf: bytearray,
    ml_sec: Section64 | None,
    old_text_va: int,
    new_text_va: int,
    old_ml_va: int,
    translate_va: Any,
) -> int:
    if ml_sec is None or ml_sec.size == 0:
        return 0
    p = ml_sec.offset
    end = p + ml_sec.size
    updated = 0
    text_delta = new_text_va - old_text_va
    while p + 8 <= end:
        ef, cnt = struct.unpack_from("<II", buf, p)
        if ef == 0 and cnt == 0:
            p += 4
            continue
        if (ef & OBJC_METHOD_LIST_DSC_DIRECT) != 0:
            raise HybridMachOError(
                "0x40000000 DSC-relative __objc_methlist requires reconstruct_dsc_macho"
            )
        if (ef & OBJC_METHOD_LIST_IS_SMALL) == 0:
            raise HybridMachOError(f"unsupported non-small __objc_methlist flags {ef:#x}")
        for i in range(cnt):
            eoff = p + 8 + i * OBJC_METHOD_LIST_SMALL_STRIDE
            n_rel, t_rel, i_rel = struct.unpack_from("<iii", buf, eoff)
            old_entry_va = old_ml_va + (eoff - ml_sec.offset)
            new_entry_va = ml_sec.addr + (eoff - ml_sec.offset)
            old_selref_va = old_entry_va + n_rel
            new_selref_va = translate_va(old_selref_va)
            new_n_rel = new_selref_va - new_entry_va

            old_types_va = old_entry_va + 4 + t_rel
            new_types_va = translate_va(old_types_va)
            new_t_rel = new_types_va - (new_entry_va + 4)

            if i_rel == 0:
                new_i_rel = 0
            else:
                old_imp_va = old_entry_va + 8 + i_rel
                new_imp_va = translate_va(old_imp_va)
                new_i_rel = new_imp_va - (new_entry_va + 8)
            struct.pack_into("<iii", buf, eoff, new_n_rel, new_t_rel, new_i_rel)
            updated += 1
        p += 8 + cnt * OBJC_METHOD_LIST_SMALL_STRIDE
        if p % 8 != 0 and p + 4 <= end and struct.unpack_from("<I", buf, p)[0] == 0:
            p += 4
    return updated


def fix_macho_segment_layout(
    source: bytes | bytearray | Path | str,
    output_path: Path | str | None = None,
    *,
    page_size: int = DEFAULT_PAGE_SIZE,
    codesign: bool = True,
    identifier: str | None = None,
) -> dict[str, Any]:
    """Reorder segments canonically, align to 16 KiB pages, and update relocations."""
    data, src_path = _load_bytes(source)
    macho = _parse_macho(data)
    if (macho.flags & MH_DYLIB_IN_CACHE) != 0:
        raise HybridMachOError(
            "binary has MH_DYLIB_IN_CACHE set; use reconstruct_dsc_macho for DSC extractions"
        )
    if not any(c.cmd == LC_DYLD_CHAINED_FIXUPS for c in macho.commands):
        raise HybridMachOError(
            "binary lacks LC_DYLD_CHAINED_FIXUPS; use reconstruct_dsc_macho for raw DSC images"
        )

    # Decode chained fixups before moving segments
    _, _, imports, fixup_sites = _decode_chained_fixups(data, macho)

    # Compute canonical segment order and packed 16 KiB layout
    old_segs = macho.segments
    indexed_sorted = sorted(enumerate(old_segs), key=lambda pair: _canonical_seg_key(pair[1], pair[0]))
    text_seg_old = next((s for s in old_segs if s.segname == "__TEXT"), None)
    if text_seg_old is None:
        raise HybridMachOError("Mach-O missing __TEXT segment")

    has_pagezero = any(s.segname == "__PAGEZERO" for s in old_segs)
    cur_va = 0x100000000 if (has_pagezero or macho.filetype == MH_EXECUTE) else 0
    if has_pagezero:
        cur_va = 0

    new_segs: list[Segment64] = []
    old_idx_to_new_idx: dict[int, int] = {}
    seg_va_map: list[tuple[int, int, int, int]] = []  # (old_start, old_end, new_start, old_fileoff)
    out_data_chunks: list[tuple[Segment64, bytes]] = []
    cur_file = 0

    for new_idx, (old_idx, seg) in enumerate(indexed_sorted):
        old_idx_to_new_idx[old_idx] = new_idx
        if seg.segname == "__PAGEZERO":
            pz = Segment64(
                segname="__PAGEZERO",
                vmaddr=0,
                vmsize=_align_up(seg.vmsize, page_size),
                fileoff=0,
                filesize=0,
                maxprot=seg.maxprot,
                initprot=seg.initprot,
                flags=seg.flags,
                sections=[],
            )
            new_segs.append(pz)
            cur_va = pz.vmaddr + pz.vmsize
            seg_va_map.append((seg.vmaddr, seg.vmaddr + seg.vmsize, pz.vmaddr, 0))
            out_data_chunks.append((pz, b""))
            continue
        if seg.segname == "__LINKEDIT":
            # Built after all data chunks
            le = Segment64(
                segname="__LINKEDIT",
                vmaddr=0,
                vmsize=0,
                fileoff=0,
                filesize=0,
                maxprot=seg.maxprot,
                initprot=seg.initprot,
                flags=seg.flags,
                sections=[],
            )
            new_segs.append(le)
            continue

        if seg.fileoff + seg.filesize > len(data):
            raise HybridMachOError(f"segment {seg.segname} exceeds file bounds")
        raw_seg = data[seg.fileoff:seg.fileoff + seg.filesize]
        new_vm = _align_up(cur_va, page_size)
        new_fo = _align_up(cur_file, page_size)
        new_fsz = _align_up(len(raw_seg), page_size) if len(raw_seg) > 0 else 0
        raw_padded = raw_seg.ljust(new_fsz, b"\x00")
        raw_vmsz = max(seg.vmsize, len(raw_seg))
        new_vmsz = _align_up(raw_vmsz, page_size)

        va_delta = new_vm - seg.vmaddr
        fo_delta = new_fo - seg.fileoff
        new_sects: list[Section64] = []
        for sec in seg.sections:
            sec_off = (sec.offset + fo_delta) if sec.offset else 0
            new_sects.append(
                Section64(
                    sectname=sec.sectname,
                    segname=sec.segname,
                    addr=sec.addr + va_delta,
                    size=sec.size,
                    offset=sec_off,
                    align=sec.align,
                    reloff=sec.reloff,
                    nreloc=sec.nreloc,
                    flags=sec.flags,
                    reserved1=sec.reserved1,
                    reserved2=sec.reserved2,
                    reserved3=sec.reserved3,
                )
            )
        ns = Segment64(
            segname=seg.segname,
            vmaddr=new_vm,
            vmsize=new_vmsz,
            fileoff=new_fo,
            filesize=new_fsz,
            maxprot=seg.maxprot,
            initprot=seg.initprot,
            flags=seg.flags,
            sections=new_sects,
        )
        new_segs.append(ns)
        seg_va_map.append((seg.vmaddr, seg.vmaddr + max(seg.vmsize, seg.filesize), new_vm, seg.fileoff))
        out_data_chunks.append((ns, raw_padded))
        cur_va = new_vm + new_vmsz
        cur_file = new_fo + new_fsz

    linkedit_seg = next((s for s in new_segs if s.segname == "__LINKEDIT"), None)
    if linkedit_seg is None:
        raise HybridMachOError("Mach-O missing __LINKEDIT segment")
    linkedit_seg.vmaddr = _align_up(cur_va, page_size)
    linkedit_seg.fileoff = _align_up(cur_file, page_size)

    def old_seg_for_va(va: int) -> str | None:
        for s in old_segs:
            if s.segname == "__PAGEZERO":
                continue
            if s.vmaddr <= va < s.vmaddr + max(s.vmsize, s.filesize):
                return s.segname
        return None

    def translate_va(old_va: int) -> int:
        for s0, s1, n0, _ in seg_va_map:
            if s0 <= old_va <= s1:
                if old_va == s1 and s0 < s1:
                    # Only treat exact end sentinel if not claimed as start of another
                    continue
                return n0 + (old_va - s0)
        for s0, s1, n0, _ in seg_va_map:
            if old_va == s1:
                return n0 + (old_va - s0)
        raise HybridMachOError(f"cannot relocate target VA {old_va:#x} (outside known segments)")

    new_text_seg = next(s for s in new_segs if s.segname == "__TEXT")
    old_text_va = text_seg_old.vmaddr
    new_text_va = new_text_seg.vmaddr

    # Assemble mutable image buffer before __LINKEDIT
    image_buf = bytearray(linkedit_seg.fileoff)
    for seg, chunk in out_data_chunks:
        if chunk:
            image_buf[seg.fileoff:seg.fileoff + len(chunk)] = chunk

    # Relocate __TEXT ADRPs, __unwind_info personalities, __objc_methlist
    new_text_sec = next((s for s in new_text_seg.sections if s.sectname == "__text"), None)
    if new_text_sec is not None:
        _relocate_text_adrp_pairs(
            image_buf,
            new_text_sec,
            old_text_va,
            new_text_va,
            old_seg_for_va,
            translate_va,
        )
    old_unwind = next((s for s in text_seg_old.sections if s.sectname == "__unwind_info"), None)
    new_unwind = next((s for s in new_text_seg.sections if s.sectname == "__unwind_info"), None)
    if old_unwind is not None and new_unwind is not None:
        _rewrite_unwind_personalities(image_buf, new_unwind, old_text_va, new_text_va, translate_va)

    old_ml = next((s for s in text_seg_old.sections if s.sectname == "__objc_methlist"), None)
    new_ml = next((s for s in new_text_seg.sections if s.sectname == "__objc_methlist"), None)
    if old_ml is not None and new_ml is not None:
        _relocate_small_methlists(
            image_buf, new_ml, old_text_va, new_text_va, old_ml.addr, translate_va
        )

    # Remap chained fixup sites to reordered segment indices & translated runtimeOffsets
    for s in fixup_sites:
        s.seg_index = old_idx_to_new_idx[s.seg_index]
        if not s.bind:
            old_target_va = old_text_va + s.target_offset
            new_target_va = translate_va(old_target_va)
            s.target_offset = new_target_va - new_text_va

    # Build new __LINKEDIT pieces
    linkedit_blob = bytearray()

    def append_le(chunk: bytes, align: int = 8) -> tuple[int, int]:
        while (len(linkedit_blob) % align) != 0:
            linkedit_blob.append(0)
        off = linkedit_seg.fileoff + len(linkedit_blob)
        linkedit_blob.extend(chunk)
        return off, len(chunk)

    cf_blob = _encode_chained_fixups(
        image_buf, new_segs, new_text_va, imports, fixup_sites, page_size=page_size
    )
    cf_off, cf_sz = append_le(cf_blob, 8)

    # Exports trie
    exp_cmd = next((c for c in macho.commands if c.cmd == LC_DYLD_EXPORTS_TRIE), None)
    exp_off = exp_sz = 0
    if exp_cmd is not None:
        eo, es = struct.unpack_from("<II", exp_cmd.raw, 8)
        if es:
            parsed_exp = _parse_exports_trie(data[eo:eo + es], old_text_va)
            reloc_exp: dict[str, tuple[Any, ...]] = {}
            for name, info in parsed_exp.items():
                if info[0] == "VA":
                    reloc_exp[name] = ("VA", info[1], translate_va(info[2]))
                elif info[0] == "STUB":
                    reloc_exp[name] = ("STUB", info[1], translate_va(info[2]), translate_va(info[3]))
                else:
                    reloc_exp[name] = info
            rebuilt_exp = _build_exports_trie(reloc_exp, new_text_va)
            exp_off, exp_sz = append_le(rebuilt_exp, 8)

    # Function starts & Data-in-code
    fs_cmd = next((c for c in macho.commands if c.cmd == LC_FUNCTION_STARTS), None)
    fs_off = fs_sz = 0
    if fs_cmd is not None:
        fo, fsz = struct.unpack_from("<II", fs_cmd.raw, 8)
        if fsz:
            fs_off, fs_sz = append_le(data[fo:fo + fsz], 8)

    dic_cmd = next((c for c in macho.commands if c.cmd == LC_DATA_IN_CODE), None)
    dic_off = dic_sz = 0
    if dic_cmd is not None:
        do, dsz = struct.unpack_from("<II", dic_cmd.raw, 8)
        if dsz:
            dic_off, dic_sz = append_le(data[do:do + dsz], 8)

    # SYMTAB & DYSYMTAB
    sym_cmd = next((c for c in macho.commands if c.cmd == LC_SYMTAB), None)
    dy_cmd = next((c for c in macho.commands if c.cmd == LC_DYSYMTAB), None)
    new_symoff = new_nsyms = new_stroff = new_strsize = 0
    new_inds_off = 0
    new_dysym_raw = b""
    if sym_cmd is not None:
        symoff, nsyms, stroff, strsize = struct.unpack_from("<IIII", sym_cmd.raw, 8)
        sym_entries = bytearray()
        for i in range(nsyms):
            n_strx, n_type, n_sect, n_desc, n_value = struct.unpack_from(
                "<IBBHQ", data, symoff + i * 16
            )
            if (n_type & N_STAB) == 0 and (n_type & N_TYPE) == N_SECT:
                n_value = translate_va(n_value)
            sym_entries.extend(struct.pack("<IBBHQ", n_strx, n_type, n_sect, n_desc, n_value))
        new_symoff, _ = append_le(bytes(sym_entries), 8)
        new_nsyms = nsyms
        if dy_cmd is not None:
            dy_vals = list(struct.unpack_from("<18I", dy_cmd.raw, 8))
            ilocal, nlocal, _iextdef, nextdef, _iundef, nundef = dy_vals[:6]
            dy_vals[2] = ilocal + nlocal
            dy_vals[4] = dy_vals[2] + nextdef
            ind_off, nind = dy_vals[12], dy_vals[13]
            if nind:
                new_inds_off, _ = append_le(data[ind_off:ind_off + nind * 4], 4)
                dy_vals[12] = new_inds_off
            else:
                dy_vals[12] = 0
            new_dysym_raw = struct.pack("<II18I", LC_DYSYMTAB, 80, *dy_vals)
        new_stroff, _ = append_le(data[stroff:stroff + strsize], 4)
        new_strsize = strsize
        while (len(linkedit_blob) % 8) != 0:
            linkedit_blob.append(0)

    linkedit_seg.filesize = len(linkedit_blob)
    linkedit_seg.vmsize = _align_up(len(linkedit_blob), page_size) if linkedit_blob else page_size

    # Rewrite load commands cleanly
    non_seg_cmds: list[bytes] = []
    for lc in macho.commands:
        if lc.cmd in (LC_SEGMENT_64, LC_CODE_SIGNATURE):
            continue
        raw = bytearray(lc.raw)
        if lc.cmd == LC_DYLD_CHAINED_FIXUPS:
            struct.pack_into("<II", raw, 8, cf_off, cf_sz)
        elif lc.cmd == LC_DYLD_EXPORTS_TRIE:
            struct.pack_into("<II", raw, 8, exp_off, exp_sz)
        elif lc.cmd == LC_FUNCTION_STARTS:
            struct.pack_into("<II", raw, 8, fs_off, fs_sz)
        elif lc.cmd == LC_DATA_IN_CODE:
            struct.pack_into("<II", raw, 8, dic_off, dic_sz)
        elif lc.cmd == LC_SYMTAB:
            struct.pack_into("<IIII", raw, 8, new_symoff, new_nsyms, new_stroff, new_strsize)
        elif lc.cmd == LC_DYSYMTAB and new_dysym_raw:
            raw = bytearray(new_dysym_raw)
        non_seg_cmds.append(bytes(raw))

    cmds_blob = b"".join(seg.pack() for seg in new_segs) + b"".join(non_seg_cmds)
    ncmds = len(new_segs) + len(non_seg_cmds)
    sizeofcmds = len(cmds_blob)
    first_sec_off = min(
        (s.offset for s in new_text_seg.sections if s.offset > 0),
        default=new_text_seg.filesize,
    )
    if 32 + sizeofcmds > first_sec_off:
        raise HybridMachOError(
            f"rewritten load commands ({32 + sizeofcmds:#x}) exceed first __TEXT section ({first_sec_off:#x})"
        )

    header = struct.pack(
        "<IIIIIIII",
        MH_MAGIC_64,
        macho.cputype,
        macho.cpusubtype,
        macho.filetype,
        ncmds,
        sizeofcmds,
        macho.flags & ~MH_DYLIB_IN_CACHE,
        macho.reserved,
    )
    image_buf[0:32] = header
    image_buf[32:32 + sizeofcmds] = cmds_blob
    image_buf[32 + sizeofcmds:first_sec_off] = b"\x00" * (first_sec_off - (32 + sizeofcmds))
    image_buf.extend(linkedit_blob)
    final_bytes = bytes(image_buf)

    if output_path is not None:
        out_p = Path(output_path)
        _atomic_write_bytes(out_p, final_bytes)
        if codesign:
            _sign_adhoc(out_p, identifier=identifier)
            final_bytes = out_p.read_bytes()
        report = audit_macho(out_p, page_size=page_size)
        if not codesign:
            report["issues"] = [i for i in report["issues"] if "LC_CODE_SIGNATURE" not in i]
            report["ok"] = len(report["issues"]) == 0
        if not report["ok"]:
            raise HybridMachOError(f"post-fix Mach-O audit failed: {report['issues']}")
        return report

    return audit_macho(final_bytes, page_size=page_size)


# ---------------------------------------------------------------------------
# Dyld Shared Cache reader & DSC-to-standalone Mach-O reconstructor
# ---------------------------------------------------------------------------

class DyldSharedCache:
    """Bounded read-only accessor over a split Apple dyld shared cache directory."""

    def __init__(self, dsc_dir: Path, cache_name: str = "dyld_shared_cache_arm64e") -> None:
        self.dsc_dir = Path(dsc_dir)
        self.main_path = self.dsc_dir / cache_name
        if not self.main_path.is_file():
            raise HybridMachOError(f"dyld shared cache not found: {self.main_path}")

        self._fhs: dict[Path, Any] = {}
        self.maps: list[tuple[int, int, int, Path]] = []
        self.slide_regions: list[tuple[int, int, int, int, int, Path]] = []
        self.images: list[tuple[int, str]] = []
        self.img_by_path: dict[str, int] = {}
        self._image_exports_cache: dict[str, tuple[dict[str, tuple[Any, ...]], list[str], list[str]]] = {}

        with self.main_path.open("rb") as fh:
            hdr = fh.read(0x300)
            if len(hdr) < 0x200 or not hdr.startswith(b"dyld_v1"):
                raise HybridMachOError(f"invalid dyld shared cache header: {self.main_path}")
            self.shared_region_start = struct.unpack_from("<Q", hdr, 0xE0)[0]
            sub_off, sub_cnt = struct.unpack_from("<II", hdr, 0x188)
            img_off, img_cnt = struct.unpack_from("<II", hdr, 0x1C0)
            self._add_cache_file(self.main_path)

            fh.seek(sub_off)
            for _ in range(sub_cnt):
                fh.read(24)  # uuid + vmOffset
                suffix = fh.read(32).split(b"\x00", 1)[0].decode("ascii", "replace")
                sub_path = self.dsc_dir / f"{cache_name}{suffix}"
                if not sub_path.is_file():
                    raise HybridMachOError(f"missing DSC subcache file: {sub_path}")
                self._add_cache_file(sub_path)

            fh.seek(img_off)
            for _ in range(img_cnt):
                addr, _, _, path_off, _ = struct.unpack("<QQQII", fh.read(32))
                cur = fh.tell()
                fh.seek(path_off)
                ipath = fh.read(512).split(b"\x00", 1)[0].decode("utf-8", "replace")
                fh.seek(cur)
                self.images.append((addr, ipath))
                self.img_by_path[ipath] = addr

        # Cache decoded slide_info5 page starts for fast pointer lookup
        self._slide_index: list[tuple[int, int, int, int, tuple[int, ...]]] = []
        for a0, a1, foff, si_off, si_sz, p in self.slide_regions:
            fh = self._fh(p)
            fh.seek(si_off)
            ver, psize, pcnt, _pad, val_add = struct.unpack("<IIIIQ", fh.read(24))
            if ver != 5:
                raise HybridMachOError(f"unsupported DSC slideInfo version {ver} in {p.name}")
            starts = struct.unpack(f"<{pcnt}H", fh.read(pcnt * 2))
            self._slide_index.append((a0, a1, psize, val_add, starts))

    def _add_cache_file(self, path: Path) -> None:
        with path.open("rb") as mf:
            b = mf.read(0x300)
            moff, mcnt = struct.unpack_from("<II", b, 0x10)
            mf.seek(moff)
            for _ in range(mcnt):
                addr, sz, foff, _, _ = struct.unpack("<QQQII", mf.read(32))
                self.maps.append((addr, addr + sz, foff, path))
            mw_off, mw_cnt = struct.unpack_from("<II", b, 0x138)
            if mw_cnt:
                mf.seek(mw_off)
                for _ in range(mw_cnt):
                    addr, sz, foff, si_off, si_sz, _fl, _mp, _ip = struct.unpack(
                        "<QQQQQQII", mf.read(56)
                    )
                    if si_sz:
                        self.slide_regions.append((addr, addr + sz, foff, si_off, si_sz, path))

    def _fh(self, path: Path) -> Any:
        fh = self._fhs.get(path)
        if fh is None:
            fh = self._fhs[path] = path.open("rb")
        return fh

    def close(self) -> None:
        for fh in self._fhs.values():
            fh.close()
        self._fhs.clear()

    def __enter__(self) -> "DyldSharedCache":
        return self

    def __exit__(self, *args: Any) -> None:
        self.close()

    def read_va(self, va: int, size: int) -> bytes | None:
        for a0, a1, foff, path in self.maps:
            if a0 <= va < a1:
                avail = min(size, a1 - va)
                fh = self._fh(path)
                fh.seek(foff + (va - a0))
                chunk = fh.read(avail)
                if len(chunk) < size and len(chunk) == avail and a1 < va + size:
                    tail = self.read_va(a1, size - len(chunk))
                    return chunk + tail if tail is not None else chunk
                return chunk
        return None

    def read_cstr(self, va: int, maxlen: int = 512) -> bytes | None:
        b = self.read_va(va, maxlen)
        if b is None:
            return None
        return b.split(b"\x00", 1)[0]

    def decode_slide5_ptr(self, raw_qword: int) -> tuple[bool, int, int, bool, int]:
        """Decode dyld_cache_slide_pointer5 -> (auth, target_va, key_2bit, addr_div, div)."""
        auth = bool((raw_qword >> 63) & 1)
        target_va = self.shared_region_start + (raw_qword & 0x3FFFFFFFF)
        if auth:
            key_is_data = bool((raw_qword >> 51) & 1)
            addr_div = bool((raw_qword >> 50) & 1)
            div = (raw_qword >> 34) & 0xFFFF
            return True, target_va, (2 if key_is_data else 0), addr_div, div
        return False, target_va, 0, False, 0

    def find_slide5_pointers(self, va_start: int, va_end: int) -> list[tuple[int, int]]:
        """Return [(va, raw_qword)] for every slide_info5 pointer inside [va_start, va_end)."""
        results: list[tuple[int, int]] = []
        for a0, a1, psize, _val_add, starts in self._slide_index:
            if va_end <= a0 or va_start >= a1:
                continue
            ov0 = max(va_start, a0)
            ov1 = min(va_end, a1)
            p_start = (ov0 - a0) // psize
            p_end = (ov1 - 1 - a0) // psize
            for pg in range(p_start, p_end + 1):
                ps = starts[pg]
                if ps == DYLD_CHAINED_PTR_START_NONE:
                    continue
                cur_va = a0 + pg * psize + ps
                while cur_va < ov1:
                    raw_b = self.read_va(cur_va, 8)
                    if not raw_b or len(raw_b) < 8:
                        break
                    q = struct.unpack("<Q", raw_b)[0]
                    if ov0 <= cur_va < ov1:
                        results.append((cur_va, q))
                    nxt = (q >> 52) & 0x7FF
                    if nxt == 0:
                        break
                    cur_va += nxt * 8
        return results

    def find_image_path(self, query: str) -> str:
        if query in self.img_by_path:
            return query
        matches = [
            p
            for p in self.img_by_path
            if p.endswith(query) or Path(p).name == query
        ]
        if len(matches) == 1:
            return matches[0]
        if not matches:
            raise HybridMachOError(f"image not found in DSC: {query}")
        raise HybridMachOError(f"ambiguous DSC image query '{query}': {matches[:5]}")

    def parse_image_exports(
        self, path: str
    ) -> tuple[dict[str, tuple[Any, ...]], list[str], list[str]]:
        if path in self._image_exports_cache:
            return self._image_exports_cache[path]
        iva = self.img_by_path.get(path)
        if iva is None:
            res: tuple[dict[str, tuple[Any, ...]], list[str], list[str]] = ({}, [], [])
            self._image_exports_cache[path] = res
            return res
        mh0 = self.read_va(iva, 4096)
        if mh0 is None or len(mh0) < 32:
            raise HybridMachOError(f"unreadable DSC image header for {path}")
        nc, sc = struct.unpack_from("<II", mh0, 16)
        mh = self.read_va(iva, 32 + sc)
        if mh is None or len(mh) < 32 + sc:
            raise HybridMachOError(f"truncated DSC image load commands for {path}")
        pos = 32
        dylib_deps: list[str] = []
        reexports: list[str] = []
        trie_off = trie_sz = 0
        linkedit_va = linkedit_foff = 0
        for _ in range(nc):
            cmd, cs = struct.unpack_from("<II", mh, pos)
            if cmd == LC_SEGMENT_64:
                sn = mh[pos + 8:pos + 24].split(b"\x00", 1)[0].decode("ascii", "replace")
                if sn == "__LINKEDIT":
                    linkedit_va, _, linkedit_foff, _ = struct.unpack_from("<QQQQ", mh, pos + 24)
            elif cmd in (
                LC_LOAD_DYLIB,
                LC_LOAD_WEAK_DYLIB,
                LC_REEXPORT_DYLIB,
                LC_LAZY_LOAD_DYLIB,
                LC_LOAD_UPWARD_DYLIB,
            ):
                noff = struct.unpack_from("<I", mh, pos + 8)[0]
                dp = mh[pos + noff:pos + cs].split(b"\x00", 1)[0].decode("utf-8", "replace")
                dylib_deps.append(dp)
                if cmd == LC_REEXPORT_DYLIB:
                    reexports.append(dp)
            elif cmd == LC_DYLD_EXPORTS_TRIE:
                trie_off, trie_sz = struct.unpack_from("<II", mh, pos + 8)
            elif cmd in (LC_DYLD_INFO, LC_DYLD_INFO_ONLY):
                vals = struct.unpack_from("<10I", mh, pos + 8)
                if vals[8] and vals[9]:
                    trie_off, trie_sz = vals[8], vals[9]
            pos += cs

        exports: dict[str, tuple[Any, ...]] = {}
        if trie_sz and linkedit_va:
            trie_va = linkedit_va + (trie_off - linkedit_foff)
            trie_bytes = self.read_va(trie_va, trie_sz) or b""
            exports = _parse_exports_trie(trie_bytes, iva)
        res = (exports, dylib_deps, reexports)
        self._image_exports_cache[path] = res
        return res

    def _resolve_reexport_va(self, path: str, sym: str, depth: int = 0) -> int | None:
        if depth > 6:
            return None
        exps, ddeps, reexps = self.parse_image_exports(path)
        info = exps.get(sym)
        if info:
            if info[0] == "VA":
                return info[2]
            if info[0] == "STUB":
                return info[2]
            if info[0] == "REEXPORT" and 1 <= info[2] <= len(ddeps):
                return self._resolve_reexport_va(ddeps[info[2] - 1], info[3], depth + 1)
        for rp in reexps:
            v = self._resolve_reexport_va(rp, sym, depth + 1)
            if v is not None:
                return v
        return None

    def index_dependency_exports(
        self, deps: list[tuple[int, str]]
    ) -> tuple[dict[int, tuple[int, str, bool]], dict[str, tuple[int, bool]]]:
        """Build (va -> (lib_ord, sym_name, weak)) and (sym_name -> (lib_ord, weak))."""
        ranked_va: dict[int, tuple[int, int, str, bool]] = {}
        ranked_sym: dict[str, tuple[int, int, bool]] = {}

        def visit(ord_idx: int, dpath: str, is_weak: bool, seen: set[str], depth: int) -> None:
            if dpath in seen or depth > 6:
                return
            seen.add(dpath)
            exps, ddeps, reexps = self.parse_image_exports(dpath)
            for sname, info in exps.items():
                va: int | None = None
                eff_depth = depth
                if info[0] in ("VA", "STUB"):
                    va = info[2]
                elif info[0] == "REEXPORT" and 1 <= info[2] <= len(ddeps):
                    va = self._resolve_reexport_va(ddeps[info[2] - 1], info[3], depth + 1)
                    eff_depth = depth + 1
                if va is not None:
                    prev = ranked_va.get(va)
                    cand = (eff_depth, ord_idx, sname, is_weak)
                    if prev is None or (cand[0], cand[1]) < (prev[0], prev[1]):
                        ranked_va[va] = cand
                if sname not in ranked_sym or (eff_depth, ord_idx) < (
                    ranked_sym[sname][0],
                    ranked_sym[sname][1],
                ):
                    ranked_sym[sname] = (eff_depth, ord_idx, is_weak)
            for rp in reexps:
                visit(ord_idx, rp, is_weak, seen, depth + 1)

        for ord_idx, (cmd, dpath) in enumerate(deps, 1):
            visit(ord_idx, dpath, cmd == LC_LOAD_WEAK_DYLIB, set(), 0)

        va_map = {va: (o, s, w) for va, (_d, o, s, w) in ranked_va.items()}
        sym_map = {s: (o, w) for s, (_d, o, w) in ranked_sym.items()}
        return va_map, sym_map

    def objc_ro_bounds_and_sel_base(self) -> tuple[int, int, int] | None:
        """Return (objc_ro_start, objc_ro_end, scoffs_sel_pool_base) from libobjc.A.dylib."""
        libobjc_va = self.img_by_path.get("/usr/lib/libobjc.A.dylib")
        if libobjc_va is None:
            return None
        mh0 = self.read_va(libobjc_va, 4096)
        if mh0 is None or len(mh0) < 32:
            return None
        _nc, sc = struct.unpack_from("<II", mh0, 16)
        mh = self.read_va(libobjc_va, 32 + sc)
        if mh is None:
            return None
        lib_m = _parse_macho(mh)
        ro_seg = lib_m.segment("__OBJC_RO")
        scoffs_sec = lib_m.section("__DATA_CONST", "__objc_scoffs")
        if ro_seg is None or scoffs_sec is None:
            return None
        scoffs_raw = self.read_va(scoffs_sec.addr, 16)
        if not scoffs_raw or len(scoffs_raw) < 16:
            return None
        _ver, sel_q = struct.unpack("<QQ", scoffs_raw)
        _, sel_base, _, _, _ = self.decode_slide5_ptr(sel_q)
        return (ro_seg.vmaddr, ro_seg.vmaddr + ro_seg.vmsize, sel_base)


def _extract_dsc_image_raw(dsc: DyldSharedCache, img_va: int) -> tuple[MachOFile, bytearray]:
    """Assemble clean contiguous raw Mach-O segments + __LINKEDIT slices from DSC.

    In a split DSC, segments of one image can live in different subcaches with
    colliding fileoff values. Repack segments sequentially into a private linear
    buffer and rebase section/LINKEDIT offsets cleanly onto that buffer while
    leaving every original vmaddr intact for VA-based relocation.
    """
    mh0 = dsc.read_va(img_va, 4096)
    if mh0 is None or len(mh0) < 32:
        raise HybridMachOError(f"cannot read Mach-O header at DSC VA {img_va:#x}")
    _nc, sc = struct.unpack_from("<II", mh0, 16)
    mh = dsc.read_va(img_va, 32 + sc)
    if mh is None or len(mh) < 32 + sc:
        raise HybridMachOError(f"truncated load commands at DSC VA {img_va:#x}")
    macho = _parse_macho(mh)

    le_seg = macho.segment("__LINKEDIT")
    if le_seg is None:
        raise HybridMachOError("DSC image missing __LINKEDIT")

    old_le_off = le_seg.fileoff

    def read_le_slice(off: int, sz: int) -> bytes:
        if sz == 0:
            return b""
        delta = off - old_le_off
        if delta < 0:
            raise HybridMachOError(f"__LINKEDIT offset {off:#x} precedes __LINKEDIT fileoff {old_le_off:#x}")
        got = dsc.read_va(le_seg.vmaddr + delta, sz)
        if got is None or len(got) != sz:
            raise HybridMachOError(f"failed reading __LINKEDIT slice +{delta:#x} ({sz:#x}B) from DSC")
        return got

    raw = bytearray()
    for seg in macho.segments:
        if seg.segname == "__LINKEDIT":
            continue
        new_fo = len(raw)
        if seg.filesize:
            seg_bytes = dsc.read_va(seg.vmaddr, seg.filesize)
            if seg_bytes is None or len(seg_bytes) != seg.filesize:
                raise HybridMachOError(f"failed reading {seg.segname} ({seg.filesize:#x}) from DSC")
            raw.extend(seg_bytes)
        seg.fileoff = new_fo
        for sec in seg.sections:
            if (sec.flags & SECTION_TYPE_MASK) == S_ZEROFILL or (sec.offset == 0 and sec.size == 0):
                sec.offset = 0
            else:
                sec.offset = new_fo + (sec.addr - seg.vmaddr)

    new_le_off = len(raw)

    # Read and compact __LINKEDIT slices individually so shared DSC LINKEDIT gaps/pools
    # between symtab and strtab are never copied into the standalone binary.
    for lc in macho.commands:
        if lc.cmd in (LC_DYLD_EXPORTS_TRIE, LC_FUNCTION_STARTS, LC_DATA_IN_CODE):
            off, sz = struct.unpack_from("<II", lc.raw, 8)
            if sz:
                blob = read_le_slice(off, sz)
                new_off = len(raw)
                raw.extend(blob)
                mut = bytearray(lc.raw)
                struct.pack_into("<I", mut, 8, new_off)
                lc.raw = bytes(mut)

    sym_lc = next((c for c in macho.commands if c.cmd == LC_SYMTAB), None)
    if sym_lc is not None:
        symoff, nsyms, stroff, strsize = struct.unpack_from("<IIII", sym_lc.raw, 8)
        sym_raw = read_le_slice(symoff, nsyms * 16)
        str_raw = read_le_slice(stroff, strsize) if strsize else b"\x00"
        compact_str = bytearray(b"\x00")
        str_cache: dict[str, int] = {"": 0}
        compact_syms = bytearray()
        for i in range(nsyms):
            n_strx, n_type, n_sect, n_desc, n_value = struct.unpack_from("<IBBHQ", sym_raw, i * 16)
            name = _cstr_at(str_raw, n_strx)
            new_strx = str_cache.get(name)
            if new_strx is None:
                new_strx = len(compact_str)
                compact_str.extend(name.encode("utf-8") + b"\x00")
                str_cache[name] = new_strx
            compact_syms.extend(struct.pack("<IBBHQ", new_strx, n_type, n_sect, n_desc, n_value))
        while (len(raw) % 8) != 0:
            raw.append(0)
        new_symoff = len(raw)
        raw.extend(compact_syms)
        new_stroff = len(raw)
        raw.extend(compact_str)
        mut = bytearray(sym_lc.raw)
        struct.pack_into("<IIII", mut, 8, new_symoff, nsyms, new_stroff, len(compact_str))
        sym_lc.raw = bytes(mut)

    dy_lc = next((c for c in macho.commands if c.cmd == LC_DYSYMTAB), None)
    if dy_lc is not None:
        dy = list(struct.unpack_from("<18I", dy_lc.raw, 8))
        if dy[13]:
            inds_raw = read_le_slice(dy[12], dy[13] * 4)
            while (len(raw) % 4) != 0:
                raw.append(0)
            dy[12] = len(raw)
            raw.extend(inds_raw)
            mut = bytearray(dy_lc.raw)
            struct.pack_into("<18I", mut, 8, *dy)
            dy_lc.raw = bytes(mut)

    le_seg.fileoff = new_le_off
    le_seg.filesize = len(raw) - new_le_off
    return macho, raw


def _choose_import_from_addended(
    imports: list[ChainedImport],
    import_index_map: dict[tuple[int, str, bool, int], int],
    lib_ord: int,
    sym_name: str,
    weak: bool,
    addend: int = 0,
) -> int:
    key = (lib_ord, sym_name, weak, addend)
    idx = import_index_map.get(key)
    if idx is None:
        idx = len(imports)
        imports.append(ChainedImport(lib_ord, weak, sym_name, addend))
        import_index_map[key] = idx
    return idx


def _resolve_dsc_va_to_sym(
    dsc: DyldSharedCache,
    target_va: int,
    va_map: dict[int, tuple[int, str, bool]],
) -> tuple[int, str, bool, int] | None:
    hit = va_map.get(target_va)
    if hit is not None:
        return hit[0], hit[1], hit[2], 0
    return None


def reconstruct_dsc_macho(
    dsc_dir: Path | str,
    image_path: str,
    output_path: Path | str,
    *,
    extracted_macho: Path | str | None = None,
    page_size: int = DEFAULT_PAGE_SIZE,
    codesign: bool = True,
    identifier: str | None = None,
) -> dict[str, Any]:
    """Reconstruct a fully standalone, dyld4-valid Mach-O from a DSC subcache set."""
    del extracted_macho  # Reserved for optional verification hooks; DSC provides authoritative unpadded slices.
    out_p = Path(output_path)

    with DyldSharedCache(Path(dsc_dir)) as dsc:
        resolved_img_path = dsc.find_image_path(image_path)
        img_va = dsc.img_by_path[resolved_img_path]
        macho, orig_raw = _extract_dsc_image_raw(dsc, img_va)

        deps = macho.dependencies()
        va_map, sym_map = dsc.index_dependency_exports(deps)
        objc_bounds = dsc.objc_ro_bounds_and_sel_base()

        text_seg_old = macho.segment("__TEXT")
        if text_seg_old is None:
            raise HybridMachOError(f"{resolved_img_path} lacks __TEXT segment")
        text_sec_old = macho.section("__TEXT", "__text")
        if text_sec_old is None:
            raise HybridMachOError(f"{resolved_img_path} lacks __TEXT.__text section")

        # Helpers on old Mach-O
        old_segs = macho.segments

        def old_va_to_off(va: int) -> int | None:
            for s in old_segs:
                if s.segname in ("__PAGEZERO", "__LINKEDIT"):
                    continue
                if s.vmaddr <= va < s.vmaddr + s.filesize:
                    return s.fileoff + (va - s.vmaddr)
            return None

        def old_seg_for_va(va: int) -> str | None:
            for s in old_segs:
                if s.segname in ("__PAGEZERO", "__LINKEDIT"):
                    continue
                if s.vmaddr <= va < s.vmaddr + max(s.vmsize, s.filesize):
                    return s.segname
            return None

        # Parse SYMTAB / DYSYMTAB (note DSC extractor leaves iextdefsym/iundefsym stale!)
        sym_cmd = next((c for c in macho.commands if c.cmd == LC_SYMTAB), None)
        dy_cmd = next((c for c in macho.commands if c.cmd == LC_DYSYMTAB), None)
        nlist_items: list[tuple[int, int, int, int, int]] = []
        sym_names: list[str] = []
        indirect_syms: list[int] = []
        nlocal = 0
        nextdef = 0
        nundef = 0
        if sym_cmd is not None:
            symoff, nsyms, stroff, _strsize = struct.unpack_from("<IIII", sym_cmd.raw, 8)
            for i in range(nsyms):
                n_strx, n_type, n_sect, n_desc, n_value = struct.unpack_from(
                    "<IBBHQ", orig_raw, symoff + i * 16
                )
                nlist_items.append((n_strx, n_type, n_sect, n_desc, n_value))
                sym_names.append(_cstr_at(orig_raw, stroff + n_strx))
            if dy_cmd is not None:
                dy_vals = struct.unpack_from("<18I", dy_cmd.raw, 8)
                nlocal = dy_vals[1]
                nextdef = dy_vals[3]
                nundef = nsyms - (nlocal + nextdef)
                if dy_vals[13]:
                    indirect_syms = list(
                        struct.unpack_from(f"<{dy_vals[13]}I", orig_raw, dy_vals[12])
                    )

        # Build local protocol lookup from __DATA_CONST.__objc_protolist
        local_protos: dict[bytes, int] = {}
        protolist_sec = macho.section("__DATA_CONST", "__objc_protolist")
        if protolist_sec is not None and protolist_sec.size:
            for off in range(protolist_sec.offset, protolist_sec.offset + protolist_sec.size, 8):
                pq = struct.unpack_from("<Q", orig_raw, off)[0]
                _, pva, _, _, _ = dsc.decode_slide5_ptr(pq)
                po = old_va_to_off(pva)
                if po is not None and po + 16 <= len(orig_raw):
                    name_q = struct.unpack_from("<Q", orig_raw, po + 8)[0]
                    _, name_va, _, _, _ = dsc.decode_slide5_ptr(name_q)
                    no = old_va_to_off(name_va)
                    if no is not None:
                        pname = bytes(orig_raw[no:].split(b"\x00", 1)[0])
                        if pname:
                            local_protos[pname] = pva

        # Collect materializations needed in __TEXT and __DATA_CONST / __AUTH_CONST
        new_methnames = bytearray()
        new_methname_offsets: dict[bytes, int] = {}

        def intern_methname(raw_sel: bytes) -> int:
            off = new_methname_offsets.get(raw_sel)
            if off is None:
                off = len(new_methnames)
                new_methnames.extend(raw_sel + b"\x00")
                new_methname_offsets[raw_sel] = off
            return off

        # Index existing __objc_selrefs (sel_bytes -> existing_selref_old_va)
        existing_selrefs_by_name: dict[bytes, int] = {}
        extra_selrefs: list[bytes] = []
        extra_selref_idx: dict[bytes, int] = {}
        selrefs_sec_old = macho.section("__DATA_CONST", "__objc_selrefs")
        if selrefs_sec_old is not None and selrefs_sec_old.size:
            for i in range(selrefs_sec_old.size // 8):
                sq = struct.unpack_from("<Q", orig_raw, selrefs_sec_old.offset + i * 8)[0]
                _, sva, _, _, _ = dsc.decode_slide5_ptr(sq)
                sel_bytes = dsc.read_cstr(sva)
                if sel_bytes is None:
                    raise HybridMachOError(f"unreadable selector in __objc_selrefs[{i}] @ {sva:#x}")
                intern_methname(sel_bytes)
                existing_selrefs_by_name.setdefault(sel_bytes, selrefs_sec_old.addr + i * 8)

        def intern_selref(sel_bytes: bytes) -> tuple[bool, int]:
            """Return (is_existing, old_selref_va_or_extra_index)."""
            existing_va = existing_selrefs_by_name.get(sel_bytes)
            if existing_va is not None:
                return True, existing_va
            idx = extra_selref_idx.get(sel_bytes)
            if idx is None:
                intern_methname(sel_bytes)
                idx = len(extra_selrefs)
                extra_selrefs.append(sel_bytes)
                extra_selref_idx[sel_bytes] = idx
            return False, idx

        # 1) Inspect __TEXT.__objc_methlist 0xc000000f selectors
        ml_sec_old = macho.section("__TEXT", "__objc_methlist")
        ml_entries_to_patch: list[tuple[int, int, bool, int]] = []  # (entry_off, header_off, is_existing, idx_or_va)
        ml_headers_to_patch: list[tuple[int, int]] = []
        if ml_sec_old is not None and ml_sec_old.size:
            if objc_bounds is None:
                raise HybridMachOError("DSC missing /usr/lib/libobjc.A.dylib __objc_scoffs")
            _ro0, _ro1, sel_pool_base = objc_bounds
            p = ml_sec_old.offset
            ml_end = p + ml_sec_old.size
            while p + 8 <= ml_end:
                ef, cnt = struct.unpack_from("<II", orig_raw, p)
                if ef == 0 and cnt == 0:
                    p += 4
                    continue
                if (ef & OBJC_METHOD_LIST_DSC_DIRECT) != 0:
                    # Convert 0xc000000f -> 0x8000000c (clear DSC direct & sorted/fixed bits)
                    ml_headers_to_patch.append((p, OBJC_METHOD_LIST_IS_SMALL | OBJC_METHOD_LIST_SMALL_STRIDE))
                    for i in range(cnt):
                        eoff = p + 8 + i * OBJC_METHOD_LIST_SMALL_STRIDE
                        n_off = struct.unpack_from("<I", orig_raw, eoff)[0]
                        sel_bytes = dsc.read_cstr(sel_pool_base + n_off)
                        if not sel_bytes:
                            raise HybridMachOError(
                                f"failed reading 0xc000000f selector at {sel_pool_base + n_off:#x}"
                            )
                        is_ex, val = intern_selref(sel_bytes)
                        ml_entries_to_patch.append((eoff, 0, is_ex, val))
                elif (ef & OBJC_METHOD_LIST_IS_SMALL) != 0:
                    for i in range(cnt):
                        eoff = p + 8 + i * OBJC_METHOD_LIST_SMALL_STRIDE
                        n_rel = struct.unpack_from("<i", orig_raw, eoff)[0]
                        selref_va = ml_sec_old.addr + (eoff - ml_sec_old.offset) + n_rel
                        ml_entries_to_patch.append((eoff, 0, True, selref_va))
                else:
                    raise HybridMachOError(f"unsupported __objc_methlist flags {ef:#x}")
                p += 8 + cnt * OBJC_METHOD_LIST_SMALL_STRIDE
                if p % 8 != 0 and p + 4 <= ml_end and struct.unpack_from("<I", orig_raw, p)[0] == 0:
                    p += 4

        # Allocation helpers for local __got and __auth_got slots
        # Track slot requirements: list of (lib_ord, sym_name, weak, auth, diversity, addr_div, key, addend)
        got_sec_old = macho.section("__DATA_CONST", "__got")
        auth_got_sec_old = macho.section("__AUTH_CONST", "__auth_got")

        # Identify which existing __got / __auth_got slots are already pre-filled locals vs bindable!
        existing_got_binds: dict[int, tuple[int, str, bool]] = {}  # slot_idx -> (lib_ord, sym_name, weak)
        extra_got_slots: list[tuple[int, str, bool]] = []
        got_slot_lookup: dict[str, tuple[bool, int]] = {}  # sym_name -> (in_existing_got, slot_idx)

        if got_sec_old is not None and got_sec_old.size:
            n_got = got_sec_old.size // 8
            r1 = got_sec_old.reserved1
            for i in range(n_got):
                if r1 + i < len(indirect_syms):
                    sym_idx = indirect_syms[r1 + i]
                    if (sym_idx & (INDIRECT_SYMBOL_LOCAL | INDIRECT_SYMBOL_ABS)) == 0 and sym_idx < len(sym_names):
                        sname = sym_names[sym_idx]
                        if sname not in sym_map:
                            raise HybridMachOError(f"__got indirect symbol '{sname}' not found in dependency exports")
                        lo, wk = sym_map[sname]
                        existing_got_binds[i] = (lo, sname, wk)
                        got_slot_lookup.setdefault(sname, (True, i))

        def alloc_got_slot(lib_ord: int, sname: str, weak: bool) -> tuple[bool, int]:
            hit = got_slot_lookup.get(sname)
            if hit is not None:
                return hit
            if got_sec_old is not None:
                idx = len(extra_got_slots)
                extra_got_slots.append((lib_ord, sname, weak))
                got_slot_lookup[sname] = (False, idx)
                return False, idx
            raise HybridMachOError(f"binary has no __DATA_CONST.__got section for symbol {sname}")

        existing_auth_got_binds: dict[int, tuple[int, str, bool]] = {}
        extra_auth_got_slots: list[tuple[int, str, bool]] = []
        auth_got_slot_lookup: dict[str, tuple[bool, int]] = {}

        if auth_got_sec_old is not None and auth_got_sec_old.size:
            n_agot = auth_got_sec_old.size // 8
            r1 = auth_got_sec_old.reserved1
            for i in range(n_agot):
                q = struct.unpack_from("<Q", orig_raw, auth_got_sec_old.offset + i * 8)[0]
                if r1 + i < len(indirect_syms):
                    sym_idx = indirect_syms[r1 + i]
                    if (sym_idx & (INDIRECT_SYMBOL_LOCAL | INDIRECT_SYMBOL_ABS)) == 0 and sym_idx < len(sym_names):
                        sname = sym_names[sym_idx]
                        if sname not in sym_map:
                            raise HybridMachOError(
                                f"__auth_got indirect symbol '{sname}' not found in dependency exports"
                            )
                        lo, wk = sym_map[sname]
                        existing_auth_got_binds[i] = (lo, sname, wk)
                        auth_got_slot_lookup.setdefault(sname, (True, i))
                        continue
                # If non-zero local/DSC pointer without indirect symbol, resolve via slide_info5 below
                if q != 0:
                    pass

        def alloc_auth_got_slot(lib_ord: int, sname: str, weak: bool) -> tuple[bool, int]:
            hit = auth_got_slot_lookup.get(sname)
            if hit is not None:
                return hit
            if auth_got_sec_old is None:
                raise HybridMachOError(
                    f"binary has no __AUTH_CONST.__auth_got section for auth symbol {sname}"
                )
            idx = len(extra_auth_got_slots)
            extra_auth_got_slots.append((lib_ord, sname, weak))
            auth_got_slot_lookup[sname] = (False, idx)
            return False, idx

        # 2) Inspect __TEXT.__auth_stubs (16B each, matching indirect_syms[r1 + i])
        auth_stubs_sec_old = macho.section("__TEXT", "__auth_stubs")
        auth_stub_targets: list[tuple[int, tuple[bool, int]]] = []  # (stub_off, (in_existing_agot, slot_idx))
        if auth_stubs_sec_old is not None and auth_stubs_sec_old.size:
            cnt = auth_stubs_sec_old.size // 16
            r1 = auth_stubs_sec_old.reserved1
            for i in range(cnt):
                off = auth_stubs_sec_old.offset + i * 16
                w0, w1, w2, w3 = struct.unpack_from("<4I", orig_raw, off)
                if (w0 & 0x9F00001F) != 0x90000011 or (w1 & 0xFFC003FF) != 0x91000231 or w2 != ARM64_LDR_X16_X17 or w3 != ARM64_BRAA_X16_X17:
                    raise HybridMachOError(f"unexpected __auth_stubs[{i}] instruction sequence")
                sym_idx = indirect_syms[r1 + i]
                sname = sym_names[sym_idx]
                if sname not in sym_map:
                    raise HybridMachOError(f"__auth_stubs[{i}] symbol '{sname}' missing in dependency exports")
                lo, wk = sym_map[sname]
                slot_ref = alloc_auth_got_slot(lo, sname, wk)
                auth_stub_targets.append((off, slot_ref))

        # 3) Inspect __TEXT.__objc_stubs (32B each: ADRP x1, LDR x1, ADRP x17, ADD x17, LDR x16, BRAA x16 x17)
        objc_stubs_sec_old = macho.section("__TEXT", "__objc_stubs")
        objc_stub_patches: list[tuple[int, int, tuple[bool, int]]] = []  # (stub_off, old_selref_va, agot_slot_ref)
        if objc_stubs_sec_old is not None and objc_stubs_sec_old.size:
            cnt = objc_stubs_sec_old.size // 32
            for i in range(cnt):
                off = objc_stubs_sec_old.offset + i * 32
                pc = objc_stubs_sec_old.addr + i * 32
                words = struct.unpack_from("<8I", orig_raw, off)
                adrp_x1 = _decode_adrp(words[0], pc)
                cons_x1 = _parse_adrp_consumer(words[1], 1)
                adrp_x17 = _decode_adrp(words[2], pc + 8)
                cons_x17 = _parse_adrp_consumer(words[3], 17)
                if (
                    adrp_x1 is None
                    or adrp_x1[0] != 1
                    or cons_x1 is None
                    or cons_x1[0] != "MEM"
                    or adrp_x17 is None
                    or adrp_x17[0] != 17
                    or cons_x17 is None
                    or cons_x17[0] != "ADD"
                    or words[4] != ARM64_LDR_X16_X17
                    or words[5] != ARM64_BRAA_X16_X17
                ):
                    raise HybridMachOError(f"unexpected __objc_stubs[{i}] instruction sequence")
                old_selref_va = adrp_x1[1] + cons_x1[2]
                dsc_got_va = adrp_x17[1] + cons_x17[2]
                raw_got = dsc.read_va(dsc_got_va, 8)
                if not raw_got or len(raw_got) < 8:
                    raise HybridMachOError(f"unreadable __objc_stubs[{i}] DSC GOT @ {dsc_got_va:#x}")
                _auth, tgt_va, _, _, _ = dsc.decode_slide5_ptr(struct.unpack("<Q", raw_got)[0])
                resolved = _resolve_dsc_va_to_sym(dsc, tgt_va, va_map)
                if resolved is None:
                    raise HybridMachOError(f"__objc_stubs[{i}] target VA {tgt_va:#x} unresolved")
                lo, sname, wk, _ = resolved
                slot_ref = alloc_auth_got_slot(lo, sname, wk)
                objc_stub_patches.append((off, old_selref_va, slot_ref))

        # 4) Inspect out-of-__TEXT B/BL branches inside __TEXT.__text -> synthesize local auth stubs
        oob_branch_sites: list[tuple[int, bool, int]] = []  # (branch_off, is_link, stub_idx)
        oob_stub_syms: list[tuple[int, str, bool, tuple[bool, int]]] = []
        oob_stub_by_sym: dict[str, int] = {}
        t_off = text_sec_old.offset
        t_end = t_off + text_sec_old.size
        text_va_start = text_seg_old.vmaddr
        text_va_end = text_va_start + text_seg_old.filesize

        for off in range(t_off, t_end, 4):
            w = struct.unpack_from("<I", orig_raw, off)[0]
            if (w & 0x7C000000) == 0x14000000:
                pc = text_sec_old.addr + (off - t_off)
                imm26 = w & 0x03FFFFFF
                if imm26 & 0x02000000:
                    imm26 -= 0x04000000
                tgt = pc + imm26 * 4
                if not (text_va_start <= tgt < text_va_end):
                    stub_words_raw = dsc.read_va(tgt, 16)
                    if not stub_words_raw or len(stub_words_raw) < 12:
                        raise HybridMachOError(f"cannot read OOB branch target {tgt:#x} from DSC")
                    sw0, sw1, sw2, _ = struct.unpack("<4I", stub_words_raw)
                    dest_va: int | None = None
                    a0 = _decode_adrp(sw0, tgt)
                    if a0 is not None and (sw1 & 0xFFC00000) == 0x91000000 and ((sw1 >> 5) & 0x1F) == a0[0] and (sw2 & 0xFFFFFC1F) == 0xD61F0000:
                        dest_va = a0[1] + ((sw1 >> 10) & 0xFFF)
                    elif (sw0 & 0xFC000000) == 0x14000000:
                        im = sw0 & 0x03FFFFFF
                        if im & 0x02000000:
                            im -= 0x04000000
                        dest_va = tgt + im * 4
                    else:
                        raise HybridMachOError(
                            f"unsupported DSC stub island form at {tgt:#x}: {sw0:#x} {sw1:#x} {sw2:#x}"
                        )
                    resolved = _resolve_dsc_va_to_sym(dsc, dest_va, va_map)
                    if resolved is None:
                        raise HybridMachOError(
                            f"OOB branch target {tgt:#x} -> {dest_va:#x} unresolved in dependencies"
                        )
                    lo, sname, wk, _ = resolved
                    sidx = oob_stub_by_sym.get(sname)
                    if sidx is None:
                        slot_ref = alloc_auth_got_slot(lo, sname, wk)
                        sidx = len(oob_stub_syms)
                        oob_stub_syms.append((lo, sname, wk, slot_ref))
                        oob_stub_by_sym[sname] = sidx
                    oob_branch_sites.append((off, bool(w >> 31), sidx))

        # 5) Inspect __TEXT.__unwind_info personalities
        unwind_old = macho.section("__TEXT", "__unwind_info")
        unwind_pers_slots: list[tuple[int, tuple[bool, int]]] = []  # (field_off, got_slot_ref)
        if unwind_old is not None and unwind_old.size >= 28:
            base = unwind_old.offset
            ver, _, _, pers_off, pers_cnt = struct.unpack_from("<5I", orig_raw, base)
            if ver == 1 and pers_cnt:
                for i in range(pers_cnt):
                    f_off = base + pers_off + i * 4
                    rel = struct.unpack_from("<I", orig_raw, f_off)[0]
                    if rel == 0:
                        continue
                    old_got_va = text_seg_old.vmaddr + rel
                    raw_got = dsc.read_va(old_got_va, 8)
                    if not raw_got or len(raw_got) < 8:
                        raise HybridMachOError(f"unreadable __unwind_info personality @ {old_got_va:#x}")
                    _auth, tgt_va, _, _, _ = dsc.decode_slide5_ptr(struct.unpack("<Q", raw_got)[0])
                    resolved = _resolve_dsc_va_to_sym(dsc, tgt_va, va_map)
                    if resolved is None:
                        raise HybridMachOError(f"__unwind_info personality {tgt_va:#x} unresolved")
                    lo, sname, wk, _ = resolved
                    slot_ref = alloc_got_slot(lo, sname, wk)
                    unwind_pers_slots.append((f_off, slot_ref))

        # 6) Trace all ADRPs in __text and classify external vs internal consumers
        internal_adrp_plans: list[tuple[int, int, list[AdrpConsumer]]] = []
        ext_sel_add_plans: list[tuple[int, int, AdrpConsumer, bool, int]] = []  # (adrp_off, rd, consumer, is_existing_selref, selref_val)
        ext_got_add_plans: list[tuple[int, int, AdrpConsumer, bool, tuple[bool, int]]] = []
        ext_got_mem_plans: list[tuple[int, int, AdrpConsumer, tuple[bool, int]]] = []

        for off in range(t_off, t_end, 4):
            w = struct.unpack_from("<I", orig_raw, off)[0]
            if (w & 0x9F000000) != 0x90000000:
                continue
            rd, _page, cons = _trace_adrp_consumers(
                orig_raw, t_off, t_end, text_sec_old.addr, off, local_seg_for_va=old_seg_for_va
            )
            if not cons:
                raise HybridMachOError(f"unpaired ADRP at {off:#x}")
            all_local = all(old_seg_for_va(c.target_va) is not None for c in cons)
            if all_local:
                internal_adrp_plans.append((off, rd, cons))
                continue

            # External DSC target (shared selector string or shared GOT slot)
            for c in cons:
                if old_seg_for_va(c.target_va) is not None:
                    raise HybridMachOError(f"mixed internal/external ADRP consumers at {off:#x}")
            if len({c.target_va for c in cons}) != 1:
                raise HybridMachOError(
                    f"external ADRP at {off:#x} has multiple distinct targets {[hex(c.target_va) for c in cons]}"
                )
            c0 = cons[0]
            if c0.kind == "ADD":
                if objc_bounds and objc_bounds[0] <= c0.target_va < objc_bounds[1]:
                    sel_bytes = dsc.read_cstr(c0.target_va)
                    if not sel_bytes:
                        raise HybridMachOError(f"unreadable selector at {c0.target_va:#x}")
                    is_ex, sr_val = intern_selref(sel_bytes)
                    if len(cons) != 1:
                        raise HybridMachOError(f"unexpected multi-ADD selector ADRP at {off:#x}")
                    ext_sel_add_plans.append((off, rd, c0, is_ex, sr_val))
                else:
                    raw_got = dsc.read_va(c0.target_va, 8)
                    if not raw_got or len(raw_got) < 8:
                        raise HybridMachOError(f"unreadable external ADRP+ADD target {c0.target_va:#x}")
                    auth, tgt_va, _, _, _ = dsc.decode_slide5_ptr(struct.unpack("<Q", raw_got)[0])
                    resolved = _resolve_dsc_va_to_sym(dsc, tgt_va, va_map)
                    if resolved is None:
                        raise HybridMachOError(f"external ADRP+ADD GOT {c0.target_va:#x} -> {tgt_va:#x} unresolved")
                    lo, sname, wk, _ = resolved
                    slot_ref = alloc_auth_got_slot(lo, sname, wk) if auth else alloc_got_slot(lo, sname, wk)
                    if len(cons) != 1:
                        raise HybridMachOError(f"unexpected multi-ADD GOT ADRP at {off:#x}")
                    ext_got_add_plans.append((off, rd, c0, auth, slot_ref))
            else:
                if c0.scale != 3:
                    raise HybridMachOError(
                        f"unexpected external ADRP+MEM scale {c0.scale} at {c0.insn_off:#x} targeting {c0.target_va:#x}"
                    )
                raw_got = dsc.read_va(c0.target_va, 8)
                if not raw_got or len(raw_got) < 8:
                    raise HybridMachOError(f"unreadable external GOT @ {c0.target_va:#x}")
                auth, tgt_va, _, _, _ = dsc.decode_slide5_ptr(struct.unpack("<Q", raw_got)[0])
                if auth:
                    raise HybridMachOError(f"unexpected auth external ADRP+MEM GOT @ {c0.target_va:#x}")
                resolved = _resolve_dsc_va_to_sym(dsc, tgt_va, va_map)
                if resolved is None:
                    raise HybridMachOError(f"external ADRP+MEM GOT {c0.target_va:#x} -> {tgt_va:#x} unresolved")
                lo, sname, wk, _ = resolved
                slot_ref = alloc_got_slot(lo, sname, wk)
                for c in cons:
                    ext_got_mem_plans.append((off, rd, c, slot_ref))

        # 7) Plan new segment & section layout (canonical order + 16K alignment!)
        # Build __TEXT extension sections cleanly right after old __TEXT filesize
        new_text_base_end = text_seg_old.filesize
        stubs_offset = _align_up(new_text_base_end, 16) if oob_stub_syms else new_text_base_end
        stubs_size = len(oob_stub_syms) * 16
        methname_ex_offset = stubs_offset + stubs_size
        methname_ex_size = len(new_methnames)
        new_text_raw_end = methname_ex_offset + methname_ex_size
        new_text_filesize = _align_up(new_text_raw_end, page_size)

        # Build canonical non-TEXT, non-LINKEDIT data segments with per-section resizing
        indexed_sorted = sorted(
            enumerate(old_segs), key=lambda pair: _canonical_seg_key(pair[1], pair[0])
        )
        new_segs: list[Segment64] = []
        new_seg_payloads: dict[str, bytearray] = {}
        sec_reloc_map: list[tuple[int, int, int]] = []  # (old_sec_start, old_sec_end, new_sec_start)
        seg_reloc_fallback: list[tuple[int, int, int]] = []  # (old_seg_start, old_seg_end, new_seg_start)

        cur_va = 0
        cur_file = 0

        for _old_idx, seg in indexed_sorted:
            if seg.segname == "__PAGEZERO":
                pz = Segment64(
                    segname="__PAGEZERO",
                    vmaddr=0,
                    vmsize=_align_up(seg.vmsize, page_size),
                    fileoff=0,
                    filesize=0,
                    maxprot=seg.maxprot,
                    initprot=seg.initprot,
                    flags=seg.flags,
                    sections=[],
                )
                new_segs.append(pz)
                cur_va = pz.vmaddr + pz.vmsize
                continue
            if seg.segname == "__LINKEDIT":
                new_segs.append(
                    Segment64(
                        segname="__LINKEDIT",
                        vmaddr=0,
                        vmsize=0,
                        fileoff=0,
                        filesize=0,
                        maxprot=seg.maxprot,
                        initprot=seg.initprot,
                        flags=seg.flags,
                        sections=[],
                    )
                )
                continue
            if seg.segname == "__TEXT":
                new_vm = _align_up(cur_va, page_size)
                new_fo = _align_up(cur_file, page_size)
                va_delta = new_vm - seg.vmaddr
                fo_delta = new_fo - seg.fileoff
                new_sects: list[Section64] = []
                for sec in seg.sections:
                    ns = Section64(
                        sectname=sec.sectname,
                        segname=sec.segname,
                        addr=sec.addr + va_delta,
                        size=sec.size,
                        offset=(sec.offset + fo_delta) if sec.offset else 0,
                        align=sec.align,
                        reloff=sec.reloff,
                        nreloc=sec.nreloc,
                        flags=sec.flags,
                        reserved1=sec.reserved1,
                        reserved2=sec.reserved2,
                        reserved3=sec.reserved3,
                    )
                    new_sects.append(ns)
                    sec_reloc_map.append((sec.addr, sec.addr + sec.size, ns.addr))
                if stubs_size:
                    new_sects.append(
                        Section64(
                            sectname="__stubs",
                            segname="__TEXT",
                            addr=new_vm + stubs_offset,
                            size=stubs_size,
                            offset=new_fo + stubs_offset,
                            align=4,
                            reloff=0,
                            nreloc=0,
                            flags=S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS,
                            reserved1=0,
                            reserved2=0,
                            reserved3=0,
                        )
                    )
                if methname_ex_size:
                    new_sects.append(
                        Section64(
                            sectname="__objc_methname",
                            segname="__TEXT",
                            addr=new_vm + methname_ex_offset,
                            size=methname_ex_size,
                            offset=new_fo + methname_ex_offset,
                            align=0,
                            reloff=0,
                            nreloc=0,
                            flags=0x2,  # S_CSTRING_LITERALS
                            reserved1=0,
                            reserved2=0,
                            reserved3=0,
                        )
                    )
                t_buf = bytearray(new_text_filesize)
                t_buf[:seg.filesize] = orig_raw[seg.fileoff:seg.fileoff + seg.filesize]
                if methname_ex_size:
                    t_buf[methname_ex_offset:methname_ex_offset + methname_ex_size] = new_methnames
                new_seg_payloads["__TEXT"] = t_buf
                t_seg = Segment64(
                    segname="__TEXT",
                    vmaddr=new_vm,
                    vmsize=new_text_filesize,
                    fileoff=new_fo,
                    filesize=new_text_filesize,
                    maxprot=seg.maxprot,
                    initprot=seg.initprot,
                    flags=seg.flags,
                    sections=new_sects,
                )
                new_segs.append(t_seg)
                seg_reloc_fallback.append((seg.vmaddr, seg.vmaddr + seg.vmsize, new_vm))
                cur_va = new_vm + new_text_filesize
                cur_file = new_fo + new_text_filesize
                continue

            # Data segments: check if any section inside grows (e.g. __got, __objc_selrefs, __auth_got)
            new_vm = _align_up(cur_va, page_size)
            new_fo = _align_up(cur_file, page_size)
            out_seg_buf = bytearray()
            new_sects = []
            zerofill_end_offset = None
            non_zf_cursor = 0

            for sec in seg.sections:
                sec_align_bytes = 1 << sec.align if sec.align else 1
                is_zerofill = (sec.flags & SECTION_TYPE_MASK) == S_ZEROFILL
                if is_zerofill:
                    if zerofill_end_offset is None:
                        zerofill_end_offset = len(out_seg_buf)
                    zf_cur = _align_up(zerofill_end_offset, sec_align_bytes)
                    ns = Section64(
                        sectname=sec.sectname,
                        segname=sec.segname,
                        addr=new_vm + zf_cur,
                        size=sec.size,
                        offset=0,
                        align=sec.align,
                        reloff=0,
                        nreloc=0,
                        flags=sec.flags,
                        reserved1=sec.reserved1,
                        reserved2=sec.reserved2,
                        reserved3=sec.reserved3,
                    )
                    new_sects.append(ns)
                    sec_reloc_map.append((sec.addr, sec.addr + sec.size, ns.addr))
                    zerofill_end_offset = zf_cur + sec.size
                    continue

                non_zf_cursor = _align_up(len(out_seg_buf), max(sec_align_bytes, 1))
                # If alignment gap occurred, preserve zero bytes
                if non_zf_cursor > len(out_seg_buf):
                    out_seg_buf.extend(b"\x00" * (non_zf_cursor - len(out_seg_buf)))
                sec_raw = orig_raw[sec.offset:sec.offset + sec.size]
                extra_sz = 0
                if seg.segname == "__DATA_CONST" and sec.sectname == "__got":
                    extra_sz = len(extra_got_slots) * 8
                elif seg.segname == "__DATA_CONST" and sec.sectname == "__objc_selrefs":
                    extra_sz = len(extra_selrefs) * 8
                elif seg.segname == "__AUTH_CONST" and sec.sectname == "__auth_got":
                    extra_sz = len(extra_auth_got_slots) * 8

                ns = Section64(
                    sectname=sec.sectname,
                    segname=sec.segname,
                    addr=new_vm + non_zf_cursor,
                    size=sec.size + extra_sz,
                    offset=new_fo + non_zf_cursor,
                    align=sec.align,
                    reloff=sec.reloff,
                    nreloc=sec.nreloc,
                    flags=sec.flags,
                    reserved1=sec.reserved1,
                    reserved2=sec.reserved2,
                    reserved3=sec.reserved3,
                )
                new_sects.append(ns)
                sec_reloc_map.append((sec.addr, sec.addr + sec.size, ns.addr))
                out_seg_buf.extend(sec_raw)
                if extra_sz:
                    out_seg_buf.extend(b"\x00" * extra_sz)
                non_zf_cursor = len(out_seg_buf)
                zerofill_end_offset = len(out_seg_buf)

            new_filesize = _align_up(len(out_seg_buf), page_size) if len(out_seg_buf) > 0 else 0
            while len(out_seg_buf) < new_filesize:
                out_seg_buf.append(0)
            total_vm_content = max(len(out_seg_buf), zerofill_end_offset or 0)
            new_vmsize = _align_up(total_vm_content, page_size) if total_vm_content > 0 else 0

            new_seg = Segment64(
                segname=seg.segname,
                vmaddr=new_vm,
                vmsize=new_vmsize,
                fileoff=new_fo,
                filesize=new_filesize,
                maxprot=seg.maxprot,
                initprot=seg.initprot,
                flags=seg.flags,
                sections=new_sects,
            )
            new_segs.append(new_seg)
            new_seg_payloads[seg.segname] = out_seg_buf
            seg_reloc_fallback.append((seg.vmaddr, seg.vmaddr + seg.vmsize, new_vm))
            cur_va = new_vm + new_vmsize
            cur_file = new_fo + new_filesize

        linkedit_seg = next(s for s in new_segs if s.segname == "__LINKEDIT")
        linkedit_seg.vmaddr = _align_up(cur_va, page_size)
        linkedit_seg.fileoff = _align_up(cur_file, page_size)

        new_text_seg = next(s for s in new_segs if s.segname == "__TEXT")
        new_text_va = new_text_seg.vmaddr

        def translate_va(old_va: int) -> int:
            for a0, a1, n0 in sec_reloc_map:
                if a0 <= old_va < a1:
                    return n0 + (old_va - a0)
            for a0, a1, n0 in sec_reloc_map:
                if old_va == a1 and a0 < a1:
                    return n0 + (old_va - a0)
            for a0, a1, n0 in seg_reloc_fallback:
                if a0 <= old_va < a1:
                    return n0 + (old_va - a0)
            raise HybridMachOError(f"cannot translate VA {old_va:#x} into reconstructed segments")

        # Helpers for resolving allocated __got / __auth_got / selrefs / methname VAs
        new_got_sec = next(
            (s for seg in new_segs if seg.segname == "__DATA_CONST" for s in seg.sections if s.sectname == "__got"),
            None,
        )
        new_agot_sec = next(
            (s for seg in new_segs if seg.segname == "__AUTH_CONST" for s in seg.sections if s.sectname == "__auth_got"),
            None,
        )
        new_selref_sec = next(
            (s for seg in new_segs if seg.segname == "__DATA_CONST" for s in seg.sections if s.sectname == "__objc_selrefs"),
            None,
        )

        def got_slot_va(slot_ref: tuple[bool, int]) -> int:
            assert new_got_sec is not None and got_sec_old is not None
            in_existing, idx = slot_ref
            return new_got_sec.addr + (idx * 8 if in_existing else got_sec_old.size + idx * 8)

        def agot_slot_va(slot_ref: tuple[bool, int]) -> int:
            assert new_agot_sec is not None and auth_got_sec_old is not None
            in_existing, idx = slot_ref
            return new_agot_sec.addr + (idx * 8 if in_existing else auth_got_sec_old.size + idx * 8)

        def selref_slot_va(is_existing: bool, val: int) -> int:
            if is_existing:
                return translate_va(val)
            assert new_selref_sec is not None and selrefs_sec_old is not None
            return new_selref_sec.addr + selrefs_sec_old.size + val * 8

        # 8) Patch __TEXT payload (OOB branches + local stubs, __auth_stubs, __objc_stubs,
        #    __unwind_info, __objc_methlist, internal+external ADRPs)
        t_buf = new_seg_payloads["__TEXT"]
        new_t_off = 0  # __TEXT.fileoff is 0
        new_t_sec = next(s for s in new_text_seg.sections if s.sectname == "__text")
        t_sec_off = new_t_sec.offset - new_text_seg.fileoff

        # Write local OOB stubs & patch branches
        for sidx, (_lo, _sn, _wk, slot_ref) in enumerate(oob_stub_syms):
            st_rel = stubs_offset + sidx * 16
            st_va = new_text_va + st_rel
            g_va = agot_slot_va(slot_ref)
            struct.pack_into(
                "<4I",
                t_buf,
                st_rel,
                _encode_adrp(17, st_va, g_va & ~0xFFF),
                _encode_add_imm12(17, 17, g_va & 0xFFF),
                ARM64_LDR_X16_X17,
                ARM64_BRAA_X16_X17,
            )
        for boff, is_link, sidx in oob_branch_sites:
            rel_off = boff - text_seg_old.fileoff
            pc = new_text_va + rel_off
            st_va = new_text_va + stubs_offset + sidx * 16
            struct.pack_into("<I", t_buf, rel_off, _encode_branch26(is_link, pc, st_va))

        # Patch __auth_stubs
        for soff, slot_ref in auth_stub_targets:
            rel_off = soff - text_seg_old.fileoff
            pc = new_text_va + rel_off
            g_va = agot_slot_va(slot_ref)
            struct.pack_into(
                "<2I",
                t_buf,
                rel_off,
                _encode_adrp(17, pc, g_va & ~0xFFF),
                _encode_add_imm12(17, 17, g_va & 0xFFF),
            )

        # Patch __objc_stubs
        for soff, old_selref_va, slot_ref in objc_stub_patches:
            rel_off = soff - text_seg_old.fileoff
            pc = new_text_va + rel_off
            new_sr_va = translate_va(old_selref_va)
            g_va = agot_slot_va(slot_ref)
            w1 = struct.unpack_from("<I", t_buf, rel_off + 4)[0]
            struct.pack_into(
                "<4I",
                t_buf,
                rel_off,
                _encode_adrp(1, pc, new_sr_va & ~0xFFF),
                _rewrite_adrp_consumer(w1, 3, new_sr_va & 0xFFF),
                _encode_adrp(17, pc + 8, g_va & ~0xFFF),
                _encode_add_imm12(17, 17, g_va & 0xFFF),
            )

        # Patch __unwind_info personalities
        if unwind_pers_slots:
            for f_off, slot_ref in unwind_pers_slots:
                rel_off = f_off - text_seg_old.fileoff
                g_va = got_slot_va(slot_ref)
                struct.pack_into("<I", t_buf, rel_off, g_va - new_text_va)

        # Patch __objc_methlist (0xc000000f -> 0x8000000c, selref relative!)
        for hdr_off, new_ef in ml_headers_to_patch:
            struct.pack_into("<I", t_buf, hdr_off - text_seg_old.fileoff, new_ef)
        for eoff, _, is_ex, val in ml_entries_to_patch:
            rel_off = eoff - text_seg_old.fileoff
            entry_va = new_text_va + rel_off
            sr_va = selref_slot_va(is_ex, val)
            struct.pack_into("<i", t_buf, rel_off, sr_va - entry_va)

        # Patch internal + external ADRPs
        for adrp_off, rd, cons in internal_adrp_plans:
            rel_a = adrp_off - text_seg_old.fileoff
            pc = new_text_va + rel_a
            new_pages = {translate_va(c.target_va) & ~0xFFF for c in cons}
            if len(new_pages) != 1:
                raise HybridMachOError(
                    f"internal ADRP at {adrp_off:#x} spans multiple 4 KiB pages after relocation"
                )
            new_pg = next(iter(new_pages))
            struct.pack_into("<I", t_buf, rel_a, _encode_adrp(rd, pc, new_pg))
            for c in cons:
                rel_c = c.insn_off - text_seg_old.fileoff
                new_tgt = translate_va(c.target_va)
                w = struct.unpack_from("<I", t_buf, rel_c)[0]
                struct.pack_into("<I", t_buf, rel_c, _rewrite_adrp_consumer(w, c.scale, new_tgt & 0xFFF))

        for adrp_off, rd, c, is_ex, sr_val in ext_sel_add_plans:
            rel_a = adrp_off - text_seg_old.fileoff
            rel_c = c.insn_off - text_seg_old.fileoff
            pc = new_text_va + rel_a
            sr_va = selref_slot_va(is_ex, sr_val)
            if (sr_va & 7) != 0:
                raise HybridMachOError(f"selref {sr_va:#x} not 8-byte aligned")
            struct.pack_into("<I", t_buf, rel_a, _encode_adrp(rd, pc, sr_va & ~0xFFF))
            w = struct.unpack_from("<I", t_buf, rel_c)[0]
            dst_reg = w & 0x1F
            if dst_reg == 31:
                raise HybridMachOError(f"unexpected ADD into sp for selector at {c.insn_off:#x}")
            ldr_word = 0xF9400000 | (((sr_va & 0xFFF) >> 3) << 10) | ((rd & 0x1F) << 5) | dst_reg
            struct.pack_into("<I", t_buf, rel_c, ldr_word)

        for adrp_off, rd, c, is_auth, slot_ref in ext_got_add_plans:
            rel_a = adrp_off - text_seg_old.fileoff
            rel_c = c.insn_off - text_seg_old.fileoff
            pc = new_text_va + rel_a
            g_va = agot_slot_va(slot_ref) if is_auth else got_slot_va(slot_ref)
            struct.pack_into("<I", t_buf, rel_a, _encode_adrp(rd, pc, g_va & ~0xFFF))
            w = struct.unpack_from("<I", t_buf, rel_c)[0]
            struct.pack_into("<I", t_buf, rel_c, _rewrite_adrp_consumer(w, 0, g_va & 0xFFF))

        for adrp_off, rd, c, slot_ref in ext_got_mem_plans:
            rel_a = adrp_off - text_seg_old.fileoff
            rel_c = c.insn_off - text_seg_old.fileoff
            pc = new_text_va + rel_a
            g_va = got_slot_va(slot_ref)
            struct.pack_into("<I", t_buf, rel_a, _encode_adrp(rd, pc, g_va & ~0xFFF))
            w = struct.unpack_from("<I", t_buf, rel_c)[0]
            struct.pack_into("<I", t_buf, rel_c, _rewrite_adrp_consumer(w, c.scale, g_va & 0xFFF))

        # 9) Walk slide_info5 on all data segments and generate ChainedFixupSites!
        imports: list[ChainedImport] = []
        import_index_map: dict[tuple[int, str, bool, int], int] = {}
        fixup_sites: list[ChainedFixupSite] = []
        recorded_fixup_offsets: set[tuple[int, int]] = set()

        new_seg_by_name = {s.segname: idx for idx, s in enumerate(new_segs)}
        old_secs_by_seg: dict[str, list[Section64]] = {s.segname: s.sections for s in old_segs}
        new_secs_by_seg: dict[str, list[Section64]] = {s.segname: s.sections for s in new_segs}

        def old_va_to_new_seg_off(old_va: int) -> tuple[int, int]:
            new_va = translate_va(old_va)
            for s_idx, nseg in enumerate(new_segs):
                if nseg.vmaddr <= new_va < nseg.vmaddr + nseg.filesize:
                    return s_idx, new_va - nseg.vmaddr
            raise HybridMachOError(f"translated VA {new_va:#x} (from {old_va:#x}) not inside file-backed segment")

        def add_fixup(site: ChainedFixupSite) -> None:
            k = (site.seg_index, site.seg_offset)
            if k in recorded_fixup_offsets:
                raise HybridMachOError(
                    f"duplicate fixup at {new_segs[site.seg_index].segname}+{site.seg_offset:#x}"
                )
            recorded_fixup_offsets.add(k)
            fixup_sites.append(site)

        for seg_old in old_segs:
            if seg_old.segname in ("__PAGEZERO", "__TEXT", "__LINKEDIT") or seg_old.filesize == 0:
                continue
            ptrs = dsc.find_slide5_pointers(seg_old.vmaddr, seg_old.vmaddr + seg_old.filesize)
            for old_ptr_va, raw_q in ptrs:
                # Identify owning section (check if it's __objc_data + 0x18 preopt cache!)
                auth, tgt_va, key, addr_div, div = dsc.decode_slide5_ptr(raw_q)
                seg_idx, seg_off = old_va_to_new_seg_off(old_ptr_va)
                seg_buf = new_seg_payloads[new_segs[seg_idx].segname]

                # Check if inside __objc_data class preopt_cache_t
                in_objc_data = any(
                    sec.sectname == "__objc_data" and sec.addr <= old_ptr_va < sec.addr + sec.size
                    for sec in old_secs_by_seg[seg_old.segname]
                )
                if old_va_to_off(tgt_va) is not None:
                    new_tgt_va = translate_va(tgt_va)
                    add_fixup(
                        ChainedFixupSite(
                            seg_index=seg_idx,
                            seg_offset=seg_off,
                            bind=False,
                            auth=auth,
                            target_offset=new_tgt_va - new_text_va,
                            diversity=div,
                            addr_div=addr_div,
                            key=key,
                        )
                    )
                elif objc_bounds and objc_bounds[0] <= tgt_va < objc_bounds[1]:
                    sel_bytes = dsc.read_cstr(tgt_va)
                    if sel_bytes is None:
                        raise HybridMachOError(f"unreadable selector pointer {tgt_va:#x}")
                    mn_off = intern_methname(sel_bytes)
                    local_str_va = new_text_va + methname_ex_offset + mn_off
                    add_fixup(
                        ChainedFixupSite(
                            seg_index=seg_idx,
                            seg_offset=seg_off,
                            bind=False,
                            auth=auth,
                            target_offset=local_str_va - new_text_va,
                            diversity=div,
                            addr_div=addr_div,
                            key=key,
                        )
                    )
                elif (resolved := _resolve_dsc_va_to_sym(dsc, tgt_va, va_map)) is not None:
                    lo, sname, wk, add = resolved
                    imp_idx = _choose_import_from_addended(imports, import_index_map, lo, sname, wk, add)
                    add_fixup(
                        ChainedFixupSite(
                            seg_index=seg_idx,
                            seg_offset=seg_off,
                            bind=True,
                            auth=auth,
                            import_index=imp_idx,
                            diversity=div,
                            addr_div=addr_div,
                            key=key,
                        )
                    )
                elif in_objc_data:
                    # preopt_cache_t in class_t +0x18: zero out cleanly!
                    struct.pack_into("<Q", seg_buf, seg_off, 0)
                else:
                    # Check coalesced ObjC protocol_t matching a local __objc_protolist entry
                    pdata = dsc.read_va(tgt_va, 24)
                    repointed = False
                    if pdata and len(pdata) >= 16:
                        _, pname_q = struct.unpack_from("<QQ", pdata, 0)
                        if pname_q:
                            _, pno_va, _, _, _ = dsc.decode_slide5_ptr(pname_q)
                            pns = dsc.read_cstr(pno_va)
                            if pns and pns in local_protos:
                                new_proto_va = translate_va(local_protos[pns])
                                add_fixup(
                                    ChainedFixupSite(
                                        seg_index=seg_idx,
                                        seg_offset=seg_off,
                                        bind=False,
                                        auth=auth,
                                        target_offset=new_proto_va - new_text_va,
                                        diversity=div,
                                        addr_div=addr_div,
                                        key=key,
                                    )
                                )
                                repointed = True
                    if not repointed:
                        raise HybridMachOError(
                            f"unclassified external slide_info5 pointer at {seg_old.segname} {old_ptr_va:#x} -> {tgt_va:#x}"
                        )

        # Clear DSC-only __objc_imageinfo bits (0x08 OptimizedByDyld | 0x01 IsReplacement)
        for seg_i in new_segs:
            for sec_i in seg_i.sections:
                if sec_i.sectname == "__objc_imageinfo" and sec_i.size >= 8 and seg_i.segname in new_seg_payloads:
                    rel_ii = sec_i.addr - seg_i.vmaddr
                    ver_i, fl_i = struct.unpack_from("<II", new_seg_payloads[seg_i.segname], rel_ii)
                    struct.pack_into("<II", new_seg_payloads[seg_i.segname], rel_ii, ver_i, fl_i & ~0x09)

        # Add binds for existing + newly allocated __got slots
        if new_got_sec is not None and got_sec_old is not None:
            dc_idx = new_seg_by_name["__DATA_CONST"]
            for i, (lo, sname, wk) in existing_got_binds.items():
                off = (new_got_sec.addr + i * 8) - new_segs[dc_idx].vmaddr
                if (dc_idx, off) not in recorded_fixup_offsets:
                    imp_idx = _choose_import_from_addended(imports, import_index_map, lo, sname, wk, 0)
                    add_fixup(
                        ChainedFixupSite(
                            seg_index=dc_idx,
                            seg_offset=off,
                            bind=True,
                            auth=False,
                            import_index=imp_idx,
                        )
                    )
            for i, (lo, sname, wk) in enumerate(extra_got_slots):
                off = (new_got_sec.addr + got_sec_old.size + i * 8) - new_segs[dc_idx].vmaddr
                imp_idx = _choose_import_from_addended(imports, import_index_map, lo, sname, wk, 0)
                add_fixup(
                    ChainedFixupSite(
                        seg_index=dc_idx,
                        seg_offset=off,
                        bind=True,
                        auth=False,
                        import_index=imp_idx,
                    )
                )

        # Add rebases for newly appended __objc_selrefs slots
        if new_selref_sec is not None and selrefs_sec_old is not None and extra_selrefs:
            dc_idx = new_seg_by_name["__DATA_CONST"]
            for i, sel_bytes in enumerate(extra_selrefs):
                off = (new_selref_sec.addr + selrefs_sec_old.size + i * 8) - new_segs[dc_idx].vmaddr
                mn_off = new_methname_offsets[sel_bytes]
                local_str_va = new_text_va + methname_ex_offset + mn_off
                add_fixup(
                    ChainedFixupSite(
                        seg_index=dc_idx,
                        seg_offset=off,
                        bind=False,
                        auth=False,
                        target_offset=local_str_va - new_text_va,
                    )
                )

        # Add auth binds (IA, addrDiv=1, div=0) for existing + extra __auth_got slots
        if new_agot_sec is not None and auth_got_sec_old is not None:
            ac_idx = new_seg_by_name["__AUTH_CONST"]
            for i, (lo, sname, wk) in existing_auth_got_binds.items():
                off = (new_agot_sec.addr + i * 8) - new_segs[ac_idx].vmaddr
                if (ac_idx, off) not in recorded_fixup_offsets:
                    imp_idx = _choose_import_from_addended(imports, import_index_map, lo, sname, wk, 0)
                    add_fixup(
                        ChainedFixupSite(
                            seg_index=ac_idx,
                            seg_offset=off,
                            bind=True,
                            auth=True,
                            import_index=imp_idx,
                            diversity=0,
                            addr_div=True,
                            key=0,  # IA
                        )
                    )
            for i, (lo, sname, wk) in enumerate(extra_auth_got_slots):
                off = (new_agot_sec.addr + auth_got_sec_old.size + i * 8) - new_segs[ac_idx].vmaddr
                imp_idx = _choose_import_from_addended(imports, import_index_map, lo, sname, wk, 0)
                add_fixup(
                    ChainedFixupSite(
                        seg_index=ac_idx,
                        seg_offset=off,
                        bind=True,
                        auth=True,
                        import_index=imp_idx,
                        diversity=0,
                        addr_div=True,
                        key=0,  # IA
                    )
                )

        # Assemble image up to __LINKEDIT and encode chained fixups
        image_buf = bytearray(linkedit_seg.fileoff)
        for seg in new_segs:
            if seg.segname in new_seg_payloads and seg.filesize:
                buf_chunk = new_seg_payloads[seg.segname]
                image_buf[seg.fileoff:seg.fileoff + seg.filesize] = buf_chunk[:seg.filesize]

        cf_blob = _encode_chained_fixups(
            image_buf, new_segs, new_text_va, imports, fixup_sites, page_size=page_size
        )

        # Build __LINKEDIT
        linkedit_blob = bytearray()

        def append_le(chunk: bytes, align: int = 8) -> tuple[int, int]:
            while (len(linkedit_blob) % align) != 0:
                linkedit_blob.append(0)
            off = linkedit_seg.fileoff + len(linkedit_blob)
            linkedit_blob.extend(chunk)
            return off, len(chunk)

        cf_off, cf_sz = append_le(cf_blob, 8)

        exp_cmd = next((c for c in macho.commands if c.cmd == LC_DYLD_EXPORTS_TRIE), None)
        exp_off = exp_sz = 0
        if exp_cmd is not None:
            eo, es = struct.unpack_from("<II", exp_cmd.raw, 8)
            if es:
                parsed_exp = _parse_exports_trie(orig_raw[eo:eo + es], text_seg_old.vmaddr)
                reloc_exp: dict[str, tuple[Any, ...]] = {}
                for name, info in parsed_exp.items():
                    if info[0] == "VA":
                        reloc_exp[name] = ("VA", info[1], translate_va(info[2]))
                    elif info[0] == "STUB":
                        reloc_exp[name] = ("STUB", info[1], translate_va(info[2]), translate_va(info[3]))
                    else:
                        reloc_exp[name] = info
                exp_off, exp_sz = append_le(_build_exports_trie(reloc_exp, new_text_va), 8)

        fs_cmd = next((c for c in macho.commands if c.cmd == LC_FUNCTION_STARTS), None)
        fs_off = fs_sz = 0
        if fs_cmd is not None:
            fo, fsz = struct.unpack_from("<II", fs_cmd.raw, 8)
            if fsz:
                fs_off, fs_sz = append_le(bytes(orig_raw[fo:fo + fsz]), 8)

        dic_cmd = next((c for c in macho.commands if c.cmd == LC_DATA_IN_CODE), None)
        dic_off = dic_sz = 0
        if dic_cmd is not None:
            do, dsz = struct.unpack_from("<II", dic_cmd.raw, 8)
            if dsz:
                dic_off, dic_sz = append_le(bytes(orig_raw[do:do + dsz]), 8)

        # Rebuild SYMTAB + DYSYMTAB cleanly (adding any newly needed external symbols not in UNDEFs)
        new_symoff = new_nsyms = new_stroff = new_strsize = 0
        new_dysym_raw = b""
        if sym_cmd is not None:
            existing_undef_idx: dict[str, int] = {}
            for idx in range(nlocal + nextdef, len(sym_names)):
                existing_undef_idx[sym_names[idx]] = idx

            str_pool = bytearray(orig_raw[struct.unpack_from("<I", sym_cmd.raw, 16)[0]:
                                          struct.unpack_from("<I", sym_cmd.raw, 16)[0] +
                                          struct.unpack_from("<I", sym_cmd.raw, 20)[0]])
            out_syms = bytearray()
            for i, (n_strx, n_type, n_sect, n_desc, n_value) in enumerate(nlist_items):
                if i < nlocal + nextdef:
                    if (n_type & N_STAB) == 0 and (n_type & N_TYPE) == N_SECT:
                        n_value = translate_va(n_value)
                else:
                    sname = sym_names[i]
                    if sname in sym_map:
                        lo, _wk = sym_map[sname]
                        n_desc = (n_desc & 0x00FF) | ((lo & 0xFF) << 8)
                out_syms.extend(struct.pack("<IBBHQ", n_strx, n_type, n_sect, n_desc, n_value))

            extra_undefs: dict[str, int] = {}
            for imp in imports:
                if imp.name not in existing_undef_idx and imp.name not in extra_undefs:
                    new_idx = len(nlist_items) + len(extra_undefs)
                    extra_undefs[imp.name] = new_idx
                    n_strx = len(str_pool)
                    str_pool.extend(imp.name.encode("utf-8") + b"\x00")
                    n_desc = ((imp.lib_ordinal & 0xFF) << 8) | (0x0040 if imp.weak else 0)
                    out_syms.extend(struct.pack("<IBBHQ", n_strx, N_UNDF | N_EXT, 0, n_desc, 0))

            new_symoff, _ = append_le(bytes(out_syms), 8)
            new_nsyms = len(nlist_items) + len(extra_undefs)
            if dy_cmd is not None:
                dy_vals = list(struct.unpack_from("<18I", dy_cmd.raw, 8))
                dy_vals[0] = 0
                dy_vals[1] = nlocal
                dy_vals[2] = nlocal
                dy_vals[3] = nextdef
                dy_vals[4] = nlocal + nextdef
                dy_vals[5] = nundef + len(extra_undefs)
                if indirect_syms:
                    new_inds_off, _ = append_le(struct.pack(f"<{len(indirect_syms)}I", *indirect_syms), 4)
                    dy_vals[12] = new_inds_off
                    dy_vals[13] = len(indirect_syms)
                else:
                    dy_vals[12] = 0
                    dy_vals[13] = 0
                new_dysym_raw = struct.pack("<II18I", LC_DYSYMTAB, 80, *dy_vals)
            new_stroff, _ = append_le(bytes(str_pool), 4)
            new_strsize = len(str_pool)
            while (len(linkedit_blob) % 8) != 0:
                linkedit_blob.append(0)

        linkedit_seg.filesize = len(linkedit_blob)
        linkedit_seg.vmsize = _align_up(len(linkedit_blob), page_size) if linkedit_blob else page_size

        # Rewrite load commands
        non_seg_cmds: list[bytes] = []
        saw_chained = False
        for lc in macho.commands:
            if lc.cmd in (LC_SEGMENT_64, LC_CODE_SIGNATURE, LC_DYLD_INFO, LC_DYLD_INFO_ONLY):
                continue
            raw = bytearray(lc.raw)
            if lc.cmd == LC_DYLD_CHAINED_FIXUPS:
                struct.pack_into("<II", raw, 8, cf_off, cf_sz)
                saw_chained = True
            elif lc.cmd == LC_DYLD_EXPORTS_TRIE:
                struct.pack_into("<II", raw, 8, exp_off, exp_sz)
            elif lc.cmd == LC_FUNCTION_STARTS:
                struct.pack_into("<II", raw, 8, fs_off, fs_sz)
            elif lc.cmd == LC_DATA_IN_CODE:
                struct.pack_into("<II", raw, 8, dic_off, dic_sz)
            elif lc.cmd == LC_SYMTAB:
                struct.pack_into("<IIII", raw, 8, new_symoff, new_nsyms, new_stroff, new_strsize)
            elif lc.cmd == LC_DYSYMTAB and new_dysym_raw:
                raw = bytearray(new_dysym_raw)
            non_seg_cmds.append(bytes(raw))
        if not saw_chained:
            non_seg_cmds.append(struct.pack("<IIII", LC_DYLD_CHAINED_FIXUPS, 16, cf_off, cf_sz))

        cmds_blob = b"".join(seg.pack() for seg in new_segs) + b"".join(non_seg_cmds)
        ncmds = len(new_segs) + len(non_seg_cmds)
        sizeofcmds = len(cmds_blob)
        first_sec_off = min(
            (s.offset for s in new_text_seg.sections if s.offset > 0),
            default=new_text_seg.filesize,
        )
        if 32 + sizeofcmds > first_sec_off:
            raise HybridMachOError(
                f"reconstructed load commands ({32 + sizeofcmds:#x}) exceed first __TEXT section ({first_sec_off:#x})"
            )

        header = struct.pack(
            "<IIIIIIII",
            MH_MAGIC_64,
            macho.cputype,
            macho.cpusubtype,
            macho.filetype,
            ncmds,
            sizeofcmds,
            macho.flags & ~MH_DYLIB_IN_CACHE,
            macho.reserved,
        )
        image_buf[0:32] = header
        image_buf[32:32 + sizeofcmds] = cmds_blob
        image_buf[32 + sizeofcmds:first_sec_off] = b"\x00" * (first_sec_off - (32 + sizeofcmds))
        image_buf.extend(linkedit_blob)

        agx_abi_stats = _apply_agx_hybrid27_abi_patches(
            image_buf, new_segs, resolved_img_path
        )

        _atomic_write_bytes(out_p, bytes(image_buf))
        if codesign:
            _sign_adhoc(out_p, identifier=identifier or Path(resolved_img_path).name)

        report = audit_macho(out_p, page_size=page_size)
        if not codesign:
            report["issues"] = [i for i in report["issues"] if "LC_CODE_SIGNATURE" not in i]
            report["ok"] = len(report["issues"]) == 0
        if not report["ok"]:
            raise HybridMachOError(f"reconstructed Mach-O audit failed: {report['issues']}")
        report["source_image"] = resolved_img_path
        report["stats"] = {
            "oob_branches_patched": len(oob_branch_sites),
            "oob_stubs_created": len(oob_stub_syms),
            "auth_stubs_retargeted": len(auth_stub_targets),
            "objc_stubs_retargeted": len(objc_stub_patches),
            "methlist_entries_converted": len(ml_entries_to_patch),
            "extra_selrefs": len(extra_selrefs),
            "internal_adrp_relocated": len(internal_adrp_plans),
            "external_adrp_relocated": len(ext_sel_add_plans) + len(ext_got_add_plans) + len(ext_got_mem_plans),
            "chained_fixups": len(fixup_sites),
            "chained_imports": len(imports),
            **agx_abi_stats,
        }
        return report


def _apply_agx_hybrid27_abi_patches(
    image_buf: bytearray,
    new_segs: list[Segment64],
    resolved_img_path: str,
) -> dict[str, int]:
    """Apply semantic iOS 27 (24B156) userland ABI bridges to donor AGXMetalA12/G11.

    1. `MTLTextureDescriptorPrivate.storageMode` moved `+0xc0 -> +0xd0` in 24B156
       (two new 8-byte fields `writeAccessPattern` and `placementSparsePageSize`
       inserted at `+0xb0`/`+0xb8`). Semantically locate every `ldr xB, [xR, #0xc0]`
       paired with `ldr xA, [xR, #0x68]` + `ldr xC, [xR, #0xa8]` + `sub xC, xC, #1`
       + `cmp xC, #9` and update `#0xc0 -> #0xd0`.
    2. 24B156 split G9–G12 shader compilation out of `AGXCompilerCore.framework`
       into `AGXCompilerCoreG9G12.framework`. Redirect the donor's compiler plugin
       CFString and `agxa_compiler_hash` ADRP+ADD to `AGXCompilerCoreG9G12.framework`.
    """
    img_name = Path(resolved_img_path).name
    if not (img_name.startswith("AGXMetalA12") or img_name.startswith("AGXMetalG11")):
        return {}

    text_seg = next((s for s in new_segs if s.segname == "__TEXT"), None)
    if text_seg is None:
        raise HybridMachOError("AGX hybrid27 ABI pass: missing __TEXT segment")
    text_sec = next((s for s in text_seg.sections if s.sectname == "__text"), None)
    cstring_sec = next((s for s in text_seg.sections if s.sectname == "__cstring"), None)
    old_core = b"/System/Library/PrivateFrameworks/AGXCompilerCore.framework/AGXCompilerCore\x00"
    old_hash = b"/System/Library/PrivateFrameworks/AGXCompilerCore.framework/agxa_compiler_hash\x00"
    if text_sec is None or cstring_sec is None:
        return {}
    cs_start = cstring_sec.offset
    cs_end = cs_start + cstring_sec.size
    core_pos = image_buf.find(old_core, cs_start, cs_end)
    if core_pos < 0:
        # Synthetic test stub without real AGXCompilerCore strings; leave untouched.
        return {}

    # 1. Patch MTLTextureDescriptorPrivate.storageMode loads (#0xc0 -> #0xd0)
    storage_mode_patched = 0
    t_off = text_sec.offset
    t_end = t_off + text_sec.size
    for off in range(t_off, t_end - 16, 4):
        w0 = struct.unpack_from("<I", image_buf, off)[0]
        # ldr xA, [xR, #0x68]  (64-bit unsigned-offset LDR, imm12 == 0x68/8 == 13)
        if (w0 & 0xFFC00000) != 0xF9400000 or ((w0 >> 10) & 0xFFF) != (0x68 // 8):
            continue
        base_reg = (w0 >> 5) & 0x1F
        w1 = struct.unpack_from("<I", image_buf, off + 4)[0]
        # Immediately followed by ldr xB, [xR, #0xc0]
        if (
            (w1 & 0xFFC00000) != 0xF9400000
            or ((w1 >> 5) & 0x1F) != base_reg
            or ((w1 >> 10) & 0xFFF) != (0xC0 // 8)
        ):
            continue
        # Within next 1..2 insns: ldr xC, [xR, #0xa8]; sub xC, xC, #1; cmp xC, #9
        matched = False
        for delta in (8, 12):
            if off + delta + 12 > t_end:
                break
            wa = struct.unpack_from("<I", image_buf, off + delta)[0]
            wb = struct.unpack_from("<I", image_buf, off + delta + 4)[0]
            wc = struct.unpack_from("<I", image_buf, off + delta + 8)[0]
            if (
                (wa & 0xFFC00000) == 0xF9400000
                and ((wa >> 5) & 0x1F) == base_reg
                and ((wa >> 10) & 0xFFF) == (0xA8 // 8)
            ):
                rc = wa & 0x1F
                if wb == (0xD1000400 | (rc << 5) | rc) and wc == (0xF100241F | (rc << 5)):
                    matched = True
                    break
        if matched:
            w1_new = (w1 & ~(0xFFF << 10)) | ((0xD0 // 8) << 10)
            struct.pack_into("<I", image_buf, off + 4, w1_new)
            storage_mode_patched += 1
    if storage_mode_patched == 0:
        raise HybridMachOError(
            "AGX hybrid27 ABI pass: failed to locate MTLTextureDescriptorPrivate.storageMode loads"
        )

    # 2. Redirect AGXCompilerCore.framework -> AGXCompilerCoreG9G12.framework
    new_core = b"/System/Library/PrivateFrameworks/AGXCompilerCoreG9G12.framework/AGXCompilerCoreG9G12\x00"
    new_hash = b"/System/Library/PrivateFrameworks/AGXCompilerCoreG9G12.framework/agxa_compiler_hash\x00"

    hash_pos = image_buf.find(old_hash, cs_start, cs_end)
    if hash_pos < 0:
        raise HybridMachOError(
            "AGX hybrid27 ABI pass: missing agxa_compiler_hash string in __TEXT,__cstring"
        )
    old_core_va = text_seg.vmaddr + (core_pos - text_seg.fileoff)
    old_hash_va = text_seg.vmaddr + (hash_pos - text_seg.fileoff)

    # Allocate 16-byte-aligned slots inside trailing all-zero __TEXT padding.
    last_sec_end = max(s.offset + s.size for s in text_seg.sections)
    pad_off = _align_up(last_sec_end, 16)
    need_bytes = _align_up(len(new_core), 16) + _align_up(len(new_hash), 16)
    if pad_off + need_bytes > text_seg.fileoff + text_seg.filesize:
        raise HybridMachOError(
            "AGX hybrid27 ABI pass: insufficient __TEXT trailing padding for AGXCompilerCoreG9G12 strings"
        )
    if any(b != 0 for b in image_buf[pad_off:pad_off + need_bytes]):
        raise HybridMachOError(
            "AGX hybrid27 ABI pass: __TEXT trailing padding is non-zero"
        )
    new_core_off = pad_off
    new_hash_off = pad_off + _align_up(len(new_core), 16)
    image_buf[new_core_off:new_core_off + len(new_core)] = new_core
    image_buf[new_hash_off:new_hash_off + len(new_hash)] = new_hash
    new_core_va = text_seg.vmaddr + (new_core_off - text_seg.fileoff)
    new_hash_va = text_seg.vmaddr + (new_hash_off - text_seg.fileoff)

    # 2a. Retarget CFString(old_core) in __AUTH_CONST / __DATA_CONST (preserving chained-fixup high bits)
    cfstring_patched = 0
    old_core_len = len(old_core) - 1
    new_core_len = len(new_core) - 1
    for seg in new_segs:
        if seg.segname not in ("__AUTH_CONST", "__DATA_CONST"):
            continue
        for sec in seg.sections:
            if sec.sectname != "__cfstring":
                continue
            for pos in range(sec.offset, sec.offset + sec.size - 31, 32):
                data_ptr = struct.unpack_from("<Q", image_buf, pos + 16)[0]
                str_len = struct.unpack_from("<Q", image_buf, pos + 24)[0]
                if (data_ptr & 0xFFFFFFFFF) == old_core_va and str_len == old_core_len:
                    new_data_ptr = (data_ptr & ~0xFFFFFFFFF) | new_core_va
                    struct.pack_into("<QQ", image_buf, pos + 16, new_data_ptr, new_core_len)
                    cfstring_patched += 1
    if cfstring_patched == 0:
        raise HybridMachOError(
            "AGX hybrid27 ABI pass: failed to locate AGXCompilerCore CFString"
        )

    # 2b. Retarget ADRP+ADD xrefs to old_hash_va -> new_hash_va
    hash_xrefs_patched = 0
    old_hash_page = old_hash_va & ~0xFFF
    old_hash_poff = old_hash_va & 0xFFF
    for off in range(t_off, t_end - 4, 4):
        w = struct.unpack_from("<I", image_buf, off)[0]
        pc = text_sec.addr + (off - t_off)
        dec = _decode_adrp(w, pc)
        if dec is None:
            continue
        rd, page = dec
        if page != old_hash_page:
            continue
        for j in range(1, 7):
            off2 = off + j * 4
            if off2 >= t_end:
                break
            w2 = struct.unpack_from("<I", image_buf, off2)[0]
            if (
                (w2 & 0xFFC00000) == 0x91000000
                and ((w2 >> 5) & 0x1F) == rd
                and ((w2 >> 10) & 0xFFF) == old_hash_poff
            ):
                add_rd = w2 & 0x1F
                struct.pack_into("<I", image_buf, off, _encode_adrp(rd, pc, new_hash_va & ~0xFFF))
                struct.pack_into("<I", image_buf, off2, _encode_add_imm12(add_rd, rd, new_hash_va & 0xFFF))
                hash_xrefs_patched += 1
                break
    if hash_xrefs_patched == 0:
        raise HybridMachOError(
            "AGX hybrid27 ABI pass: failed to locate agxa_compiler_hash ADRP+ADD"
        )

    # 3. Patch MTLRenderPipelineAttachmentDescriptorPrivate.pixelFormat shift (bit 36 -> bit 42, width 22)
    # In 24B156, blendingEnabled grew b1->b2 and writeMask grew b4->b5, crossing the 32-bit
    # bitfield storage-unit boundary so writeMask starts at bit 32 and pixelFormat starts at
    # bit 42 (bits 42..63, verified live on 24B156: pf=1 -> 1ULL<<42). Semantically anchor on:
    #   cbz x0, ...; ldr xN, [x0]; lsr xD, xN, #36
    # and rewrite to: lsr xD, xN, #42 (UBFM 64-bit: immr=42=0x2a, imms=63=0x3f -> 0xD36AFC00).
    pf_shift_patched = 0
    for off in range(t_off + 8, t_end, 4):
        w = struct.unpack_from("<I", image_buf, off)[0]
        # lsr xD, xN, #36  (UBFM 64-bit, immr=36=0x24, imms=63=0x3f -> 0xD364FC00)
        if (w & 0xFFFFFC00) != 0xD364FC00:
            continue
        rn = (w >> 5) & 0x1F
        rd = w & 0x1F
        w_prev = struct.unpack_from("<I", image_buf, off - 4)[0]
        # Immediately preceded by ldr xN, [x0]  (0xF9400000 | rn)
        if w_prev != (0xF9400000 | rn):
            continue
        # Preceded at -8 by cbz x0, ...  ((w & 0xFF00001F) == 0xB4000000)
        w_cbz = struct.unpack_from("<I", image_buf, off - 8)[0]
        if (w_cbz & 0xFF00001F) != 0xB4000000:
            continue
        # Replace with lsr xD, xN, #42 (UBFM 64-bit: immr=42=0x2a, imms=63=0x3f)
        w_new = 0xD36AFC00 | (rn << 5) | rd
        struct.pack_into("<I", image_buf, off, w_new)
        pf_shift_patched += 1
    if pf_shift_patched == 0:
        raise HybridMachOError(
            "AGX hybrid27 ABI pass: failed to locate MTLRenderPipelineAttachmentDescriptorPrivate pixelFormat shifts"
        )

    return {
        "agx_storage_mode_patched": storage_mode_patched,
        "agx_compiler_cfstrings_patched": cfstring_patched,
        "agx_compiler_hash_xrefs_patched": hash_xrefs_patched,
        "agx_render_pf_shifts_patched": pf_shift_patched,
    }


def _main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Audit, repair, and reconstruct iOS Mach-O binaries for dyld4")
    sub = parser.add_subparsers(dest="action", required=True)

    p_audit = sub.add_parser("audit", help="Audit a Mach-O file or directory tree")
    p_audit.add_argument("target", type=Path)

    p_fix = sub.add_parser("fix-layout", help="Fix segment ordering and 16 KiB alignment on a standalone Mach-O")
    p_fix.add_argument("input", type=Path)
    p_fix.add_argument("output", type=Path)
    p_fix.add_argument("--no-codesign", action="store_true")
    p_fix.add_argument("--identifier", default=None)

    p_dsc = sub.add_parser("reconstruct-dsc", help="Reconstruct a standalone Mach-O from a dyld shared cache")
    p_dsc.add_argument("--dsc-dir", type=Path, required=True)
    p_dsc.add_argument("--image", required=True, help="Install path or basename in DSC")
    p_dsc.add_argument("--output", type=Path, required=True)
    p_dsc.add_argument("--extracted", type=Path, default=None)
    p_dsc.add_argument("--no-codesign", action="store_true")
    p_dsc.add_argument("--identifier", default=None)

    args = parser.parse_args(argv)
    try:
        if args.action == "audit":
            res: Any = audit_tree(args.target) if args.target.is_dir() else audit_macho(args.target)
        elif args.action == "fix-layout":
            res = fix_macho_segment_layout(
                args.input,
                args.output,
                codesign=not args.no_codesign,
                identifier=args.identifier,
            )
        else:
            res = reconstruct_dsc_macho(
                args.dsc_dir,
                args.image,
                args.output,
                extracted_macho=args.extracted,
                codesign=not args.no_codesign,
                identifier=args.identifier,
            )
    except HybridMachOError as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
        return 1

    print(json.dumps(res, indent=2))
    if isinstance(res, list):
        return 0 if all(item.get("ok") for item in res) else 1
    return 0 if res.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(_main())
