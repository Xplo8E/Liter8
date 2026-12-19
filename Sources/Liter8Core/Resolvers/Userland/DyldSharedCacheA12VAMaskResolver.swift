import Capstone
import CryptoKit
import Foundation

/// Semantically rewrites A13-targeted 43-bit VA/PAC masks (`#0x000007fffffffff8`)
/// inside an `arm64e` `dyld_shared_cache` subcache to A12-safe masks and
/// updates every affected 16 KiB `CS_CodeDirectory` SHA-256 page slot in the
/// same atomic `PatchRecord` plan.
///
/// Why this is needed on A12 (`T8020` + `22H390` kernel):
/// `22H390` configures `TCR_EL1.T0SZ = 25` (39-bit VA `[38:0]`, hardware PAC
/// starting at bit 39) with `VM_MAX_ADDRESS = 0x0fc0000000` (36 bits).
/// `24B156` `libobjc.A.dylib` and `libswiftCore.dylib` use 43-bit masks
/// (`#0x000007fffffffff8`, `[42:3]`), leaving PAC bits `[42:39]` intact and
/// causing immediate `SIGSEGV` in `realizeClassWithoutSwift`.
public struct DyldSharedCacheA12VAMaskResolver: Sendable {
    public static let name = "dsc-a12-va-mask"

    private static let component = "dyld_shared_cache"
    private static let libobjcInstallName = "/usr/lib/libobjc.A.dylib"
    private static let libswiftCoreInstallName = "/usr/lib/swift/libswiftCore.dylib"

    // ARM64 64-bit logical-immediate encodings (`N = 1`, `immr = 0x3d`):
    // bits [22:10] = (N << 12) | (immr << 6) | imms
    //   0x1f67 (N=1, immr=0x3d, imms=0x27) -> #0x000007fffffffff8 (bits [42:3])
    //   0x1f63 (N=1, immr=0x3d, imms=0x23) -> #0x0000007ffffffff8 (bits [38:3])
    //   0x1f60 (N=1, immr=0x3d, imms=0x20) -> #0x0000000ffffffff8 (bits [35:3])
    private static let imm13Mask43: UInt32 = 0x1F67
    private static let imm13Mask39: UInt32 = 0x1F63
    private static let imm13Mask36: UInt32 = 0x1F60
    private static let imms43: UInt32 = 0x27
    private static let imms39: UInt32 = 0x23
    private static let imms36: UInt32 = 0x20

    private static let mask43: UInt64 = 0x0000_07FF_FFFF_FFF8
    private static let mask39: UInt64 = 0x0000_007F_FFFF_FFF8
    private static let mask36: UInt64 = 0x0000_000F_FFFF_FFF8
    private static let autoreleasePoolPtrMask: UInt64 = 0x0F00_FFFF_FFFF_FFFF

    // Opcode-class masks for 64-bit logical immediates with `N = 1` (bit 22):
    //   ORR Xd, XZR, #imm: sf=1 opc=01 100100 N=1 | Rn=31(XZR) -> mask 0xffc0_03e0 == 0xb240_03e0
    //   AND Xd, Xn,  #imm: sf=1 opc=00 100100 N=1               -> mask 0xffc0_0000 == 0x9240_0000
    //   ANDS Xd, Xn, #imm: sf=1 opc=11 100100 N=1               -> mask 0xffc0_0000 == 0xf240_0000
    //   MOVK Xd, #0xf00, LSL #48: sf=1 opc=11 100101 hw=11 imm16=0x0f00 -> mask 0xffff_ffe0 == 0xf2e1_e000
    private static let orrXZRLocalImm64Mask: UInt32 = 0xFFC0_03E0
    private static let orrXZRLocalImm64Value: UInt32 = 0xB240_03E0
    private static let logicalImm64OpMask: UInt32 = 0xFFC0_0000
    private static let andImm64Value: UInt32 = 0x9240_0000
    private static let andsImm64Value: UInt32 = 0xF240_0000
    private static let movk0xF00LSL48Mask: UInt32 = 0xFFFF_FFE0
    private static let movk0xF00LSL48Value: UInt32 = 0xF2E1_E000

    public init() {}

    public func resolve(in image: BinaryImage) throws -> [PatchRecord] {
        let layout = try DyldSharedCacheLayout(image: image)
        let libobjc = try layout.dylib(named: Self.libobjcInstallName)
        let libswiftCore = try layout.dylib(named: Self.libswiftCoreInstallName)

        let codeLimit = layout.codeDirectory.codeLimit
        let libobjcText = try requireMappedRange(
            dylib: libobjc,
            segment: "__TEXT",
            section: "__text",
            codeLimit: codeLimit,
            requireFourByteAlignment: true
        )
        let libobjcConst = try requireMappedRange(
            dylib: libobjc,
            segment: "__TEXT",
            section: "__const",
            codeLimit: codeLimit,
            requireFourByteAlignment: false
        )
        let libswiftCoreText = try requireMappedRange(
            dylib: libswiftCore,
            segment: "__TEXT",
            section: "__text",
            codeLimit: codeLimit,
            requireFourByteAlignment: true
        )

        let objcText = try resolveLibobjcText(in: image, range: libobjcText)
        let objcConst = try resolveLibobjcConst(in: image, range: libobjcConst)
        let swiftText = try resolveLibswiftCoreText(in: image, range: libswiftCoreText)

        let states = [
            objcText.isAlreadyApplied,
            objcConst.isAlreadyApplied,
            swiftText.isAlreadyApplied,
        ]
        guard let isAlreadyApplied = states.first,
              states.allSatisfy({ $0 == isAlreadyApplied })
        else {
            throw PatchfinderError.invalidFixture(
                "mixed patched and unpatched state across dyld_shared_cache targets"
            )
        }

        let codeRecords = (objcText.records + objcConst.records + swiftText.records)
            .sorted { $0.offset < $1.offset }
        try validateNonOverlappingCodeRecords(codeRecords, codeLimit: codeLimit)

        let csRecords = try buildCodeSignatureRecords(
            for: codeRecords,
            in: image,
            codeDirectory: layout.codeDirectory,
            isAlreadyApplied: isAlreadyApplied
        )
        return codeRecords + csRecords
    }

    // MARK: - Section Bounds

    private func requireMappedRange(
        dylib: DyldCacheDylib,
        segment: String,
        section: String,
        codeLimit: UInt64,
        requireFourByteAlignment: Bool
    ) throws -> Range<UInt64> {
        guard let sec = dylib.section(segment: segment, named: section),
              let range = sec.fileRange
        else {
            throw PatchfinderError.missingAnchor("\(dylib.installName) \(segment),\(section)")
        }
        let minimumSize: UInt64 = requireFourByteAlignment ? 4 : 8
        guard range.upperBound <= codeLimit,
              range.upperBound - range.lowerBound >= minimumSize
        else {
            throw PatchfinderError.invalidFixture(
                "\(dylib.installName) \(segment),\(section) range \(range.lowerBound.hex)..\(range.upperBound.hex) is invalid"
            )
        }
        if requireFourByteAlignment {
            guard range.lowerBound.isMultiple(of: 4) else {
                throw PatchfinderError.invalidFixture(
                    "\(dylib.installName) \(segment),\(section) is not 4-byte aligned"
                )
            }
        }
        return range
    }

    // MARK: - libobjc.A.dylib __TEXT,__text

    private struct ResolvedPart {
        let records: [PatchRecord]
        let isAlreadyApplied: Bool
    }

    private func resolveLibobjcText(in image: BinaryImage, range: Range<UInt64>) throws -> ResolvedPart {
        var cleanMov: [PatchRecord] = []
        var patchedMov: [PatchRecord] = []
        var cleanAnd: [PatchRecord] = []
        var patchedAnd: [PatchRecord] = []

        var offset = range.lowerBound
        while offset + 4 <= range.upperBound {
            let word = try image.readUInt32(at: offset)
            let imm13 = (word >> 10) & 0x1FFF

            if (word & Self.orrXZRLocalImm64Mask) == Self.orrXZRLocalImm64Value {
                if imm13 == Self.imm13Mask43 || imm13 == Self.imm13Mask39,
                   offset + 8 <= range.upperBound
                {
                    let next = try image.readUInt32(at: offset + 4)
                    let rd = word & 0x1F
                    if (next & Self.movk0xF00LSL48Mask) == Self.movk0xF00LSL48Value,
                       (next & 0x1F) == rd
                    {
                        let unpatchedWord = replacingImms(word, imms: Self.imms43)
                        let patchedWord = replacingImms(word, imms: Self.imms39)
                        let record = PatchRecord(
                            id: "dsc.libobjc.text.mov.\(offset.hex)",
                            component: Self.component,
                            offset: offset,
                            original: unpatchedWord,
                            replacement: patchedWord,
                            summary: "Clamp libobjc MOV+MOVK class-data mask from 43-bit to 39-bit A12 VA space",
                            evidence: [
                                "\(Self.libobjcInstallName) __TEXT,__text at \(offset.hex)",
                                "MOV X\(rd), #mask followed by MOVK X\(rd), #0xf00, LSL #48",
                            ]
                        )
                        if imm13 == Self.imm13Mask43 {
                            cleanMov.append(record)
                        } else {
                            patchedMov.append(record)
                        }
                    }
                }
            } else if (word & Self.logicalImm64OpMask) == Self.andImm64Value
                || (word & Self.logicalImm64OpMask) == Self.andsImm64Value
            {
                if imm13 == Self.imm13Mask43 || imm13 == Self.imm13Mask36 {
                    let isANDS = (word & Self.logicalImm64OpMask) == Self.andsImm64Value
                    let mnemonic = isANDS ? "ANDS" : "AND"
                    let unpatchedWord = replacingImms(word, imms: Self.imms43)
                    let patchedWord = replacingImms(word, imms: Self.imms36)
                    let record = PatchRecord(
                        id: "dsc.libobjc.text.\(mnemonic.lowercased()).\(offset.hex)",
                        component: Self.component,
                        offset: offset,
                        original: unpatchedWord,
                        replacement: patchedWord,
                        summary: "Clamp libobjc \(mnemonic) pointer mask from 43-bit to 36-bit A12 ISA_MASK",
                        evidence: [
                            "\(Self.libobjcInstallName) __TEXT,__text at \(offset.hex)",
                            "\(mnemonic) X\(word & 0x1F), X\((word >> 5) & 0x1F), #mask",
                        ]
                    )
                    if imm13 == Self.imm13Mask43 {
                        cleanAnd.append(record)
                    } else {
                        patchedAnd.append(record)
                    }
                }
            }

            offset += 4
        }

        // Clean 24B156 libobjc.A.dylib has zero pre-existing 0x1f63 MOV+MOVK and
        // zero pre-existing 0x1f60 AND/ANDS instructions, so any coexistence of
        // 0x1f67 with 0x1f63/0x1f60 indicates partial/corrupted state.
        let movTotal = cleanMov.count + patchedMov.count
        let andTotal = cleanAnd.count + patchedAnd.count
        guard movTotal > 0 else {
            throw PatchfinderError.noCandidate("\(Self.name) libobjc MOV+MOVK")
        }
        guard andTotal > 0 else {
            throw PatchfinderError.noCandidate("\(Self.name) libobjc AND/ANDS")
        }
        guard cleanMov.isEmpty || patchedMov.isEmpty,
              cleanAnd.isEmpty || patchedAnd.isEmpty,
              cleanMov.isEmpty == cleanAnd.isEmpty
        else {
            throw PatchfinderError.invalidFixture(
                "mixed patched and unpatched state in \(Self.libobjcInstallName) __TEXT,__text"
            )
        }

        if cleanMov.isEmpty {
            return ResolvedPart(records: patchedMov + patchedAnd, isAlreadyApplied: true)
        }
        return ResolvedPart(records: cleanMov + cleanAnd, isAlreadyApplied: false)
    }

    // MARK: - libobjc.A.dylib __TEXT,__const

    private func resolveLibobjcConst(in image: BinaryImage, range: Range<UInt64>) throws -> ResolvedPart {
        // Locate the exported `objc_debug_*` const cluster in libobjc __TEXT,__const:
        //   M - 0x30: _objc_debug_class_rw_data_mask      (0x000007fffffffff8 -> 0x0000007ffffffff8)
        //   M - 0x28: _objc_debug_indexed_isa_magic_mask  (0)
        //   M - 0x20: _objc_debug_indexed_isa_magic_value (0)
        //   M - 0x18: _objc_debug_indexed_isa_index_mask  (0)
        //   M - 0x10: _objc_debug_indexed_isa_index_shift (0)
        //   M - 0x08: _objc_debug_isa_class_mask          (0x000007fffffffff8 -> 0x0000000ffffffff8)
        //   M + 0x00: _objc_debug_isa_magic_mask          (1)
        //   M + 0x08: _objc_debug_isa_magic_value         (1)
        //   M + 0x10: _objc_debug_swift_stable_abi_bit    (2)
        //   M + 0x18..0x60: contains _objc_debug_autoreleasepoolpage_ptr_mask (0x0f00ffffffffffff)
        let alignedStart = (range.lowerBound + 7) & ~UInt64(7)
        let minimumAnchor = max(alignedStart, range.lowerBound + 0x30)
        var anchorMatches: [UInt64] = []

        if minimumAnchor + 0x20 <= range.upperBound {
            var cursor = minimumAnchor
            while cursor + 0x20 <= range.upperBound {
                if try image.readUInt64(at: cursor) == 1,
                   try image.readUInt64(at: cursor + 8) == 1,
                   try image.readUInt64(at: cursor + 16) == 2,
                   try image.readUInt64(at: cursor - 0x28) == 0,
                   try image.readUInt64(at: cursor - 0x20) == 0,
                   try image.readUInt64(at: cursor - 0x18) == 0,
                   try image.readUInt64(at: cursor - 0x10) == 0
                {
                    let windowStart = cursor + 0x18
                    let windowEnd = min(cursor + 0x60, range.upperBound - 8)
                    var probe = windowStart
                    var foundPtrMask = false
                    while probe <= windowEnd {
                        if try image.readUInt64(at: probe) == Self.autoreleasePoolPtrMask {
                            foundPtrMask = true
                            break
                        }
                        probe += 8
                    }
                    if foundPtrMask {
                        anchorMatches.append(cursor)
                    }
                }
                cursor += 8
            }
        }

        guard let anchor = anchorMatches.first, anchorMatches.count == 1 else {
            if anchorMatches.isEmpty {
                throw PatchfinderError.missingAnchor("objc_debug_* __TEXT,__const cluster")
            }
            throw PatchfinderError.ambiguousAnchor(
                "objc_debug_* __TEXT,__const cluster",
                count: anchorMatches.count
            )
        }

        let rwDataOffset = anchor - 0x30
        let isaClassOffset = anchor - 0x08
        let rwDataValue = try image.readUInt64(at: rwDataOffset)
        let isaClassValue = try image.readUInt64(at: isaClassOffset)

        let rwClean = rwDataValue == Self.mask43
        let rwPatched = rwDataValue == Self.mask39
        let isaClean = isaClassValue == Self.mask43
        let isaPatched = isaClassValue == Self.mask36

        if !rwClean && !rwPatched {
            throw PatchfinderError.preimageMismatch(
                id: "dsc.libobjc.const.objc_debug_class_rw_data_mask",
                offset: rwDataOffset,
                expected: littleEndianData(Self.mask43),
                found: try image.bytes(at: rwDataOffset, count: 8)
            )
        }
        if !isaClean && !isaPatched {
            throw PatchfinderError.preimageMismatch(
                id: "dsc.libobjc.const.objc_debug_isa_class_mask",
                offset: isaClassOffset,
                expected: littleEndianData(Self.mask43),
                found: try image.bytes(at: isaClassOffset, count: 8)
            )
        }
        guard rwClean == isaClean else {
            throw PatchfinderError.invalidFixture(
                "mixed patched and unpatched state in \(Self.libobjcInstallName) __TEXT,__const"
            )
        }

        let records = [
            PatchRecord(
                id: "dsc.libobjc.const.objc_debug_class_rw_data_mask",
                component: Self.component,
                offset: rwDataOffset,
                originalBytes: littleEndianData(Self.mask43),
                replacementBytes: littleEndianData(Self.mask39),
                summary: "Clamp _objc_debug_class_rw_data_mask to 39-bit A12 VA space",
                evidence: [
                    "objc_debug_* cluster anchored at \(anchor.hex)",
                    "_objc_debug_class_rw_data_mask at \(rwDataOffset.hex)",
                ]
            ),
            PatchRecord(
                id: "dsc.libobjc.const.objc_debug_isa_class_mask",
                component: Self.component,
                offset: isaClassOffset,
                originalBytes: littleEndianData(Self.mask43),
                replacementBytes: littleEndianData(Self.mask36),
                summary: "Clamp _objc_debug_isa_class_mask to 36-bit A12 ISA_MASK",
                evidence: [
                    "objc_debug_* cluster anchored at \(anchor.hex)",
                    "_objc_debug_isa_class_mask at \(isaClassOffset.hex)",
                ]
            ),
        ]
        return ResolvedPart(records: records, isAlreadyApplied: rwPatched)
    }

    // MARK: - libswiftCore.dylib __TEXT,__text

    private func resolveLibswiftCoreText(in image: BinaryImage, range: Range<UInt64>) throws -> ResolvedPart {
        var cleanRecords: [PatchRecord] = []
        var patchedRecords: [PatchRecord] = []
        var disassembler: Disassembler?

        func getDisassembler() throws -> Disassembler {
            if let disassembler { return disassembler }
            let created = try Disassembler(arch: CS_ARCH_AARCH64, mode: CS_MODE_LITTLE_ENDIAN)
            created.detail = true
            disassembler = created
            return created
        }

        var offset = range.lowerBound
        while offset + 4 <= range.upperBound {
            let word = try image.readUInt32(at: offset)
            if (word & Self.logicalImm64OpMask) == Self.andImm64Value {
                let imm13 = (word >> 10) & 0x1FFF
                let sourceReg = (word >> 5) & 0x1F
                if (imm13 == Self.imm13Mask43 || imm13 == Self.imm13Mask39),
                   sourceReg < 31,
                   try isSwiftClassDataMask(
                       at: offset,
                       sourceReg: sourceReg,
                       in: range,
                       image: image,
                       getDisassembler: getDisassembler
                   )
                {
                    let unpatchedWord = replacingImms(word, imms: Self.imms43)
                    let patchedWord = replacingImms(word, imms: Self.imms39)
                    let record = PatchRecord(
                        id: "dsc.libswiftCore.text.and.\(offset.hex)",
                        component: Self.component,
                        offset: offset,
                        original: unpatchedWord,
                        replacement: patchedWord,
                        summary: "Clamp libswiftCore cls->data() mask from 43-bit to 39-bit A12 VA space",
                        evidence: [
                            "\(Self.libswiftCoreInstallName) __TEXT,__text at \(offset.hex)",
                            "AND X\(word & 0x1F), X\(sourceReg), #mask preceded by cls->data() load",
                        ]
                    )
                    if imm13 == Self.imm13Mask43 {
                        cleanRecords.append(record)
                    } else {
                        patchedRecords.append(record)
                    }
                }
            }
            offset += 4
        }

        let total = cleanRecords.count + patchedRecords.count
        guard total > 0 else {
            throw PatchfinderError.noCandidate("\(Self.name) libswiftCore cls->data() AND")
        }
        guard cleanRecords.isEmpty || patchedRecords.isEmpty else {
            throw PatchfinderError.invalidFixture(
                "mixed patched and unpatched state in \(Self.libswiftCoreInstallName) __TEXT,__text"
            )
        }

        if cleanRecords.isEmpty {
            return ResolvedPart(records: patchedRecords, isAlreadyApplied: true)
        }
        return ResolvedPart(records: cleanRecords, isAlreadyApplied: false)
    }

    private func isSwiftClassDataMask(
        at offset: UInt64,
        sourceReg: UInt32,
        in range: Range<UInt64>,
        image: BinaryImage,
        getDisassembler: () throws -> Disassembler
    ) throws -> Bool {
        guard offset >= range.lowerBound + 4 else { return false }
        let prev1 = try image.readUInt32(at: offset - 4)

        // Case 1: Immediate predecessor is `ldr xS, [xB, #0x20]` (`xB != SP`).
        if isDirectClassDataLoad(prev1, loadedReg: sourceReg) {
            return true
        }

        // Case 2: Within 2 instructions (`offset - 8` + `offset - 4`):
        // either `ldr xT, [xB, #8]!; ldr xS, [xB, #0x18]` (advances xB by 8 then
        // reads old [xB + 0x20]), or `ldr xS, [xB, #0x20]` + one non-clobbering
        // instruction.
        if offset >= range.lowerBound + 8 {
            let prev2 = try image.readUInt32(at: offset - 8)
            if isPreIndexedClassDataPair(first: prev2, second: prev1, loadedReg: sourceReg) {
                return true
            }
            if isDirectClassDataLoad(prev2, loadedReg: sourceReg),
               try isBenignPreservingInstruction(
                   at: offset - 4,
                   preservedReg: sourceReg,
                   in: image,
                   disassembler: try getDisassembler()
               )
            {
                return true
            }
        }

        // Case 3: Out-of-line branch target (for example `cbnz x28, target` after
        // `ldr x8, [x26, #0x20]` and stack setup, where `offset - 4` is an
        // unconditional branch/return so there is no linear fall-through).
        if isUnconditionalControlTransfer(prev1) {
            let windowStart = max(range.lowerBound, offset - min(offset - range.lowerBound, 0x400))
            var incomingBranches: [UInt64] = []
            var scan = windowStart
            while scan + 4 <= offset {
                let candidate = try image.readUInt32(at: scan)
                if intraFunctionBranchTarget(instruction: candidate, at: scan) == offset {
                    incomingBranches.append(scan)
                }
                scan += 4
            }
            if !incomingBranches.isEmpty {
                let dis = try getDisassembler()
                let allEdgesLoadClassData = try incomingBranches.allSatisfy { branchOffset in
                    try hasPrecedingClassDataLoad(
                        beforeBranchAt: branchOffset,
                        targetReg: sourceReg,
                        in: range,
                        image: image,
                        disassembler: dis
                    )
                }
                if allEdgesLoadClassData {
                    return true
                }
            }
        }

        return false
    }

    private func hasPrecedingClassDataLoad(
        beforeBranchAt branchOffset: UInt64,
        targetReg: UInt32,
        in range: Range<UInt64>,
        image: BinaryImage,
        disassembler: Disassembler
    ) throws -> Bool {
        var step = 1
        while step <= 8 {
            let probe = branchOffset - UInt64(step * 4)
            guard probe >= range.lowerBound else { break }
            let word = try image.readUInt32(at: probe)
            if isDirectClassDataLoad(word, loadedReg: targetReg) {
                return true
            }
            if probe >= range.lowerBound + 4 {
                let earlier = try image.readUInt32(at: probe - 4)
                if isPreIndexedClassDataPair(first: earlier, second: word, loadedReg: targetReg) {
                    return true
                }
            }
            guard try isBenignPreservingInstruction(
                at: probe,
                preservedReg: targetReg,
                in: image,
                disassembler: disassembler
            ) else {
                return false
            }
            step += 1
        }
        return false
    }

    /// `LDR X<loadedReg>, [X<base>, #0x20]` (unsigned offset, 64-bit, `base < 31`).
    /// Fixed encoding: `size=11 V=0 opc=01 01 imm12=4` -> `(word & 0xffff_fc1f) == (0xf940_1000 | rt)`.
    private func isDirectClassDataLoad(_ word: UInt32, loadedReg: UInt32) -> Bool {
        let base = (word >> 5) & 0x1F
        return base < 31 && (word & 0xFFFF_FC1F) == (0xF940_1000 | (loadedReg & 0x1F))
    }

    /// `LDR Xt, [Xb, #8]!` (`0xf840_8c00` class, `Xb < 31, Xt < 31, Xt != Xb`)
    /// followed by `LDR X<loadedReg>, [Xb, #0x18]` (`0xf940_0c00` class, same `Xb`).
    private func isPreIndexedClassDataPair(
        first: UInt32,
        second: UInt32,
        loadedReg: UInt32
    ) -> Bool {
        guard (first & 0xFFFF_FC00) == 0xF840_8C00 else { return false }
        let base1 = (first >> 5) & 0x1F
        let rt1 = first & 0x1F
        guard base1 < 31, rt1 < 31, rt1 != base1 else { return false }

        let base2 = (second >> 5) & 0x1F
        return base2 == base1
            && (second & 0xFFFF_FC1F) == (0xF940_0C00 | (loadedReg & 0x1F))
    }

    private func isUnconditionalControlTransfer(_ word: UInt32) -> Bool {
        if ARM64.isReturn(word) { return true }
        if (word & 0xFC00_0000) == 0x1400_0000 { return true } // B <imm26>
        if (word & 0xFFFF_FC1F) == 0xD61F_0000 { return true } // BR Xn
        if (word & 0xFFFF_F81F) == 0xD61F_081F { return true } // BRAAZ / BRABZ
        if (word & 0xFFFF_F800) == 0xD71F_0800 { return true } // BRAA / BRAB
        if (word & 0xFFE0_001F) == 0xD420_0000 { return true } // BRK #imm16
        return false
    }

    private func intraFunctionBranchTarget(instruction: UInt32, at offset: UInt64) -> UInt64? {
        if (instruction & 0xFC00_0000) == 0x1400_0000 {
            return ARM64.directBranchTarget(instruction: instruction, at: offset)
        }
        return ARM64.anyConditionalTarget(instruction: instruction, at: offset)
    }

    private func isBenignPreservingInstruction(
        at offset: UInt64,
        preservedReg: UInt32,
        in image: BinaryImage,
        disassembler: Disassembler
    ) throws -> Bool {
        let bytes = try image.bytes(at: offset, count: 4)
        let instructions = disassembler.disassemble(code: bytes, address: offset)
        guard instructions.count == 1,
              let insn = instructions.first,
              insn.size == 4
        else {
            return false
        }

        let forbiddenGroups: Set<UInt8> = [
            UInt8(CS_GRP_JUMP.rawValue),
            UInt8(CS_GRP_CALL.rawValue),
            UInt8(CS_GRP_RET.rawValue),
            UInt8(CS_GRP_IRET.rawValue),
            UInt8(CS_GRP_INT.rawValue),
            UInt8(CS_GRP_BRANCH_RELATIVE.rawValue),
        ]
        if insn.groups.contains(where: { forbiddenGroups.contains($0) }) {
            return false
        }

        // In AArch64, writing either `Wn` or `Xn` modifies `Xn`.
        for reg in insn.regsWritten {
            if let name = disassembler.registerName(UInt32(reg)),
               registerMatches(name, index: preservedReg)
            {
                return false
            }
        }
        if let operands = insn.aarch64?.operands {
            for op in operands where op.type == AARCH64_OP_REG {
                let writesReg = (op.access.rawValue & CS_AC_WRITE.rawValue) != 0
                if writesReg,
                   let name = disassembler.registerName(UInt32(op.reg.rawValue)),
                   registerMatches(name, index: preservedReg)
                {
                    return false
                }
            }
        }
        return true
    }

    private func registerMatches(_ name: String, index: UInt32) -> Bool {
        if name == "x\(index)" || name == "w\(index)" {
            return true
        }
        if index == 29 && name == "fp" { return true }
        if index == 30 && name == "lr" { return true }
        return false
    }

    // MARK: - CodeDirectory Page Hash Records

    private func validateNonOverlappingCodeRecords(
        _ sorted: [PatchRecord],
        codeLimit: UInt64
    ) throws {
        for record in sorted {
            guard !record.originalBytes.isEmpty,
                  record.originalBytes.count == record.replacementBytes.count
            else {
                throw PatchfinderError.invalidPatch(id: record.id, reason: "invalid record byte lengths")
            }
            guard record.offset <= codeLimit,
                  UInt64(record.originalBytes.count) <= codeLimit - record.offset
            else {
                throw PatchfinderError.invalidFixture(
                    "patch \(record.id) at \(record.offset.hex) exceeds CS_CodeDirectory codeLimit \(codeLimit.hex)"
                )
            }
        }
        for pair in zip(sorted, sorted.dropFirst()) {
            guard pair.0.offset + UInt64(pair.0.originalBytes.count) <= pair.1.offset else {
                throw PatchfinderError.overlappingPatches(offset: pair.1.offset)
            }
        }
    }

    private func buildCodeSignatureRecords(
        for sortedCodeRecords: [PatchRecord],
        in image: BinaryImage,
        codeDirectory: DyldCacheCodeDirectory,
        isAlreadyApplied: Bool
    ) throws -> [PatchRecord] {
        let pageSize = codeDirectory.pageSize
        var recordsByPage: [Int: [PatchRecord]] = [:]

        for record in sortedCodeRecords {
            let start = record.offset
            let end = start + UInt64(record.originalBytes.count)
            let firstPage = Int(start / pageSize)
            let lastPage = Int((end - 1) / pageSize)
            for pageIndex in firstPage...lastPage {
                recordsByPage[pageIndex, default: []].append(record)
            }
        }

        var csRecords: [PatchRecord] = []
        csRecords.reserveCapacity(recordsByPage.count)

        for pageIndex in recordsByPage.keys.sorted() {
            let pageStart = UInt64(pageIndex) * pageSize
            let pageEnd = min(pageStart + pageSize, codeDirectory.codeLimit)
            let pageLength = Int(pageEnd - pageStart)
            let currentSlice = try image.bytes(at: pageStart, count: pageLength)

            var prePage = currentSlice
            var postPage = currentSlice

            for record in recordsByPage[pageIndex] ?? [] {
                let recStart = record.offset
                let recEnd = recStart + UInt64(record.originalBytes.count)
                let overlapStart = max(pageStart, recStart)
                let overlapEnd = min(pageEnd, recEnd)

                let pageSubStart = Int(overlapStart - pageStart)
                let pageSubEnd = Int(overlapEnd - pageStart)
                let recSubStart = Int(overlapStart - recStart)
                let recSubEnd = Int(overlapEnd - recStart)

                prePage.replaceSubrange(
                    pageSubStart..<pageSubEnd,
                    with: record.originalBytes[recSubStart..<recSubEnd]
                )
                postPage.replaceSubrange(
                    pageSubStart..<pageSubEnd,
                    with: record.replacementBytes[recSubStart..<recSubEnd]
                )
            }

            let preHash = Data(SHA256.hash(data: prePage))
            let postHash = Data(SHA256.hash(data: postPage))
            guard preHash != postHash else {
                throw PatchfinderError.invalidFixture(
                    "SHA-256 pre and post digests collided for page \(pageIndex)"
                )
            }

            let slotID = "dsc.codesignature.page-\(pageIndex)"
            let slotOffset = try codeDirectory.codeSlotOffset(forPage: pageIndex)
            let currentSlot = try image.bytes(at: slotOffset, count: Int(codeDirectory.hashSize))
            let expectedSlot = isAlreadyApplied ? postHash : preHash
            guard currentSlot == expectedSlot else {
                throw PatchfinderError.preimageMismatch(
                    id: slotID,
                    offset: slotOffset,
                    expected: expectedSlot,
                    found: currentSlot
                )
            }

            csRecords.append(
                PatchRecord(
                    id: slotID,
                    component: Self.component,
                    offset: slotOffset,
                    originalBytes: preHash,
                    replacementBytes: postHash,
                    summary: "Update CS_CodeDirectory SHA-256 slot for modified 16 KiB page \(pageIndex)",
                    evidence: [
                        "CS_CodeDirectory page \(pageIndex) (\(pageStart.hex)..\(pageEnd.hex))",
                        "hash slot at \(slotOffset.hex)",
                    ]
                )
            )
        }

        return csRecords
    }

    // MARK: - Bit & Data Helpers

    private func replacingImms(_ word: UInt32, imms: UInt32) -> UInt32 {
        (word & ~UInt32(0x3F << 10)) | ((imms & 0x3F) << 10)
    }

    private func littleEndianData(_ value: UInt64) -> Data {
        var little = value.littleEndian
        return withUnsafeBytes(of: &little) { Data($0) }
    }
}
