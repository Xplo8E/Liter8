import Capstone
import Foundation

struct ADRPAddReference: Equatable {
    let adrpOffset: UInt64
    let addOffset: UInt64
    let target: UInt64
}

enum ARM64 {
    // Common patch payload instructions. Keeping their mnemonics beside the
    // words makes call sites readable without mentally decoding ARM64 hex.
    static let nop: UInt32 = 0xD503_201F       // NOP
    static let movX0Zero: UInt32 = 0xD280_0000 // MOV X0,#0
    static let movX0One: UInt32 = 0xD280_0020  // MOV X0,#1
    static let movW0One: UInt32 = 0x5280_0020  // MOV W0,#1
    static let movW0Zero: UInt32 = 0x5280_0000 // MOV W0,#0
    static let ret: UInt32 = 0xD65F_03C0       // RET

    /// Encode `ADRP Xn, target@page` using file-relative addresses.
    ///
    /// Raw iBoot payloads use the same relative coordinate system for the code
    /// and nearby data addressed by these instructions. We still validate the
    /// signed 21-bit page range instead of truncating an unreachable target.
    static func encodeADRP(register: UInt32, instructionOffset: UInt64, target: UInt64) -> UInt32? {
        guard register < 32 else { return nil }
        let pcPage = Int64(bitPattern: instructionOffset & ~UInt64(0xFFF))
        let targetPage = Int64(bitPattern: target & ~UInt64(0xFFF))
        let byteDelta = targetPage &- pcPage
        guard byteDelta.isMultiple(of: 0x1000) else { return nil }

        let pageDelta = byteDelta / 0x1000
        guard pageDelta >= -(1 << 20), pageDelta < (1 << 20) else { return nil }
        let immediate = UInt32(truncatingIfNeeded: pageDelta) & 0x1F_FFFF
        let immlo = immediate & 0x3
        let immhi = (immediate >> 2) & 0x7_FFFF
        // 0x90000000 is the fixed opcode field for ADRP Xd,<page>.
        return 0x9000_0000 | (immlo << 29) | (immhi << 5) | register
    }

    /// Encode the 64-bit `ADD Xd, Xn, #imm12` form used to finish an
    /// ADRP+ADD address materialization pair.
    static func encodeAddImmediate(destination: UInt32, source: UInt32, immediate: UInt32) -> UInt32? {
        guard destination < 32, source < 32, immediate < 0x1000 else { return nil }
        // 0x91000000 selects 64-bit ADD (immediate), without LSL #12.
        return 0x9100_0000 | (immediate << 10) | (source << 5) | destination
    }

    /// Encode `LDR Wt,[Xn,#imm12]` (unsigned offset, scaled by the 4-byte
    /// access width).
    static func encodeLoadWordUnsigned(destination: UInt32, base: UInt32, byteOffset: UInt32) -> UInt32? {
        guard destination < 32, base < 32, byteOffset % 4 == 0, byteOffset / 4 < 0x1000 else {
            return nil
        }
        // 0xB9400000 is LDR Wt,[Xn,#imm12]; imm12 counts 4-byte words.
        return 0xB940_0000 | ((byteOffset / 4) << 10) | (base << 5) | destination
    }

    /// Retarget a CBZ/CBNZ while preserving its width, sense and tested
    /// register. Useful when the existing branch has exactly the right
    /// predicate but the desired outcome is a different local basic block.
    static func encodeCompareBranch(
        like instruction: UInt32,
        at instructionAddress: UInt64,
        target: UInt64
    ) -> UInt32? {
        guard instruction & 0x7E00_0000 == 0x3400_0000 else { return nil }
        let delta = Int64(bitPattern: target) - Int64(bitPattern: instructionAddress)
        guard delta.isMultiple(of: 4) else { return nil }
        let words = delta / 4
        guard words >= -(1 << 18), words < (1 << 18) else { return nil }
        let immediate = UInt32(truncatingIfNeeded: words) & 0x7_FFFF
        return (instruction & 0xFF00_001F) | (immediate << 5)
    }

    static func encodeMOVZ32(destination: UInt32, immediate: UInt16) -> UInt32? {
        guard destination < 32 else { return nil }
        // 0x52800000 is MOVZ Wd,#imm16 (normally printed as MOV).
        return 0x5280_0000 | (UInt32(immediate) << 5) | destination
    }

    static func encodeMOVK32Shift16(destination: UInt32, immediate: UInt16) -> UInt32? {
        guard destination < 32 else { return nil }
        // 0x72A00000 is MOVK Wd,#imm16,LSL#16.
        return 0x72A0_0000 | (UInt32(immediate) << 5) | destination
    }

    /// Scan one or more mapped executable ranges for `ADRP+ADD` pairs targeting
    /// any address in `targets`, avoiding per-instruction bounds checks and
    /// segment lookups.
    static func adrpAddReferences(
        in image: BinaryImage,
        toTargets targets: [UInt64],
        maximumInstructionGap: Int = 8,
        mappedRanges: [(fileRange: Range<UInt64>, vmDelta: UInt64)]
    ) -> [ADRPAddReference] {
        guard maximumInstructionGap > 0, !targets.isEmpty else { return [] }
        let singleTarget = targets.count == 1 ? targets[0] : nil
        // Maximum ADD immediate displacement is imm12 << 12 = 0x00FF_F000.
        let maxAddDisplacement: UInt64 = 0x00FF_F000
        var references: [ADRPAddReference] = []

        image.withRawBuffer { raw in
            let imageEnd = UInt64(raw.count)
            for mapped in mappedRanges where mapped.fileRange.lowerBound < mapped.fileRange.upperBound {
                var adrpOffset = (mapped.fileRange.lowerBound + 3) & ~UInt64(3)
                let rangeEnd = min(mapped.fileRange.upperBound, imageEnd)
                guard rangeEnd >= 4 else { continue }
                let lastInstruction = rangeEnd - 4
                let vmDelta = mapped.vmDelta

                while adrpOffset <= lastInstruction {
                    let adrp = UInt32(littleEndian: raw.loadUnaligned(
                        fromByteOffset: Int(adrpOffset),
                        as: UInt32.self
                    ))
                    guard isADRP(adrp) else {
                        adrpOffset += 4
                        continue
                    }

                    let page = adrpTarget(instruction: adrp, at: adrpOffset &+ vmDelta)
                    let reachable: Bool
                    if let singleTarget {
                        reachable = (singleTarget &- page) <= maxAddDisplacement
                    } else {
                        var hit = false
                        for target in targets where (target &- page) <= maxAddDisplacement {
                            hit = true
                            break
                        }
                        reachable = hit
                    }
                    guard reachable else {
                        adrpOffset += 4
                        continue
                    }

                    let adrpRegister = Int(adrp & 0x1F)
                    for distance in 1...maximumInstructionGap {
                        let addOffset = adrpOffset + UInt64(distance * 4)
                        guard addOffset <= lastInstruction else { break }
                        let add = UInt32(littleEndian: raw.loadUnaligned(
                            fromByteOffset: Int(addOffset),
                            as: UInt32.self
                        ))
                        guard isImmediateADD(add) else { continue }

                        let destination = Int(add & 0x1F)
                        let source = Int((add >> 5) & 0x1F)
                        guard destination == adrpRegister, source == adrpRegister else { continue }

                        let resolved = page &+ addImmediate(instruction: add)
                        if let singleTarget {
                            if resolved == singleTarget {
                                references.append(.init(
                                    adrpOffset: adrpOffset,
                                    addOffset: addOffset,
                                    target: resolved
                                ))
                            }
                        } else if targets.contains(resolved) {
                            references.append(.init(
                                adrpOffset: adrpOffset,
                                addOffset: addOffset,
                                target: resolved
                            ))
                        }
                    }
                    adrpOffset += 4
                }
            }
        }
        return references
    }

    static func adrpAddReferences(
        in image: BinaryImage,
        toTargets targets: [UInt64],
        maximumInstructionGap: Int = 8,
        scanRanges: [Range<UInt64>]? = nil,
        addressForFileOffset: (UInt64) -> UInt64 = { $0 }
    ) throws -> [ADRPAddReference] {
        guard maximumInstructionGap > 0, !targets.isEmpty else { return [] }
        let singleTarget = targets.count == 1 ? targets[0] : nil
        let maxAddDisplacement: UInt64 = 0x00FF_F000

        // Raw decoding is deliberate here: an ADRP+ADD xref is cheap to scan
        // across the whole image and Capstone is reserved for local semantic
        // validation once an anchor has narrowed the search space.
        var references: [ADRPAddReference] = []
        let ranges = scanRanges ?? [UInt64(0)..<UInt64(image.count)]

        image.withRawBuffer { raw in
            let imageEnd = UInt64(raw.count)
            for range in ranges where range.lowerBound < range.upperBound {
                var adrpOffset = (range.lowerBound + 3) & ~UInt64(3)
                let rangeEnd = min(range.upperBound, imageEnd)
                guard rangeEnd >= 4 else { continue }
                let lastInstruction = rangeEnd - 4

                while adrpOffset <= lastInstruction {
                    let adrp = UInt32(littleEndian: raw.loadUnaligned(
                        fromByteOffset: Int(adrpOffset),
                        as: UInt32.self
                    ))
                    guard isADRP(adrp) else {
                        adrpOffset += 4
                        continue
                    }

                    // ADRP uses the runtime PC. For flat iBoot payloads the caller
                    // supplies identity mapping; Mach-O callers provide vmaddr.
                    let page = adrpTarget(
                        instruction: adrp,
                        at: addressForFileOffset(adrpOffset)
                    )
                    let reachable: Bool
                    if let singleTarget {
                        reachable = (singleTarget &- page) <= maxAddDisplacement
                    } else {
                        var hit = false
                        for target in targets where (target &- page) <= maxAddDisplacement {
                            hit = true
                            break
                        }
                        reachable = hit
                    }
                    guard reachable else {
                        adrpOffset += 4
                        continue
                    }

                    let adrpRegister = Int(adrp & 0x1F)

                    // Compilers may schedule independent instructions between the
                    // page materialization and the ADD, so do not require adjacency.
                    for distance in 1...maximumInstructionGap {
                        let addOffset = adrpOffset + UInt64(distance * 4)
                        guard addOffset <= lastInstruction else { break }
                        let add = UInt32(littleEndian: raw.loadUnaligned(
                            fromByteOffset: Int(addOffset),
                            as: UInt32.self
                        ))
                        guard isImmediateADD(add) else { continue }

                        let destination = Int(add & 0x1F)
                        let source = Int((add >> 5) & 0x1F)
                        guard destination == adrpRegister, source == adrpRegister else { continue }

                        let resolved = page &+ addImmediate(instruction: add)
                        if let singleTarget {
                            if resolved == singleTarget {
                                references.append(.init(
                                    adrpOffset: adrpOffset,
                                    addOffset: addOffset,
                                    target: resolved
                                ))
                            }
                        } else if targets.contains(resolved) {
                            references.append(.init(
                                adrpOffset: adrpOffset,
                                addOffset: addOffset,
                                target: resolved
                            ))
                        }
                    }
                    adrpOffset += 4
                }
            }
        }
        return references
    }

    static func adrpAddReferences(
        in image: BinaryImage,
        to target: UInt64,
        maximumInstructionGap: Int = 8,
        scanRanges: [Range<UInt64>]? = nil,
        addressForFileOffset: (UInt64) -> UInt64 = { $0 }
    ) throws -> [ADRPAddReference] {
        try adrpAddReferences(
            in: image,
            toTargets: [target],
            maximumInstructionGap: maximumInstructionGap,
            scanRanges: scanRanges,
            addressForFileOffset: addressForFileOffset
        )
    }

    private static func isADRP(_ instruction: UInt32) -> Bool {
        // Opcode-class test for ADRP Xd,<page>; immediate and register vary.
        instruction & 0x9F00_0000 == 0x9000_0000
    }

    private static func isImmediateADD(_ instruction: UInt32) -> Bool {
        // Opcode-class test for ADD W/Xd,W/Xn,#imm.
        instruction & 0x7F00_0000 == 0x1100_0000
    }

    static func adrpTarget(instruction: UInt32, at offset: UInt64) -> UInt64 {
        let immlo = Int64((instruction >> 29) & 0x3)
        let immhi = Int64((instruction >> 5) & 0x7FFFF)
        let encoded = (immhi << 2) | immlo
        // ADRP carries a signed 21-bit page displacement split across immhi
        // and immlo. Explicit subtraction avoids relying on signed shift rules.
        let signedPages = (encoded & (1 << 20)) == 0 ? encoded : encoded - (1 << 21)
        let page = Int64(bitPattern: offset & ~UInt64(0xFFF))
        return UInt64(bitPattern: page &+ (signedPages << 12))
    }

    static func addImmediate(instruction: UInt32) -> UInt64 {
        let immediate = UInt64((instruction >> 10) & 0xFFF)
        return ((instruction >> 22) & 1) == 1 ? immediate << 12 : immediate
    }

    static func branchLinkTarget(instruction: UInt32, at offset: UInt64) -> UInt64? {
        guard instruction & 0xFC00_0000 == 0x9400_0000 else { return nil }
        return directBranchTarget(instruction: instruction, at: offset)
    }

    /// Encode a direct B or BL after every semantic destination has been
    /// resolved. Keeping this in one checked helper prevents injected shims
    /// from silently truncating an out-of-range 26-bit displacement.
    static func encodeDirectBranch(
        link: Bool,
        instructionOffset: UInt64,
        target: UInt64
    ) -> UInt32? {
        let delta = Int64(bitPattern: target) - Int64(bitPattern: instructionOffset)
        guard delta.isMultiple(of: 4) else { return nil }
        let words = delta / 4
        guard words >= -(1 << 25), words < (1 << 25) else { return nil }
        // BL has opcode 0x94000000; B has opcode 0x14000000.
        let opcode: UInt32 = link ? 0x9400_0000 : 0x1400_0000
        return opcode | (UInt32(truncatingIfNeeded: words) & 0x03FF_FFFF)
    }

    /// Decode either direct B form. BL-only callers should continue using
    /// `branchLinkTarget` so their intent remains explicit.
    static func directBranchTarget(instruction: UInt32, at offset: UInt64) -> UInt64? {
        let opcode = instruction & 0xFC00_0000
        guard opcode == 0x1400_0000 || opcode == 0x9400_0000 else { return nil }
        let encoded = Int64(instruction & 0x03FF_FFFF)
        let signed = (encoded & (1 << 25)) == 0 ? encoded : encoded - (1 << 26)
        return UInt64(bitPattern: Int64(bitPattern: offset) &+ signed * 4)
    }

    static func conditionalTarget(instruction: UInt32, at offset: UInt64) -> UInt64? {
        let isCompareBranch = instruction & 0x7E00_0000 == 0x3400_0000
        let isConditionalBranch = instruction & 0xFF00_0010 == 0x5400_0000
        guard isCompareBranch || isConditionalBranch else { return nil }

        let encoded = Int64((instruction >> 5) & 0x7_FFFF)
        let signed = (encoded & (1 << 18)) == 0 ? encoded : encoded - (1 << 19)
        return UInt64(bitPattern: Int64(bitPattern: offset) &+ signed * 4)
    }

    static func testBranchTarget(instruction: UInt32, at offset: UInt64) -> UInt64? {
        guard instruction & 0x7E00_0000 == 0x3600_0000 else { return nil }
        // TBZ/TBNZ use a signed imm14 in bits 18...5. Do not confuse it
        // with CBZ/B.cond's wider imm19 field.
        let encoded = Int64((instruction >> 5) & 0x3FFF)
        let signed = (encoded & (1 << 13)) == 0 ? encoded : encoded - (1 << 14)
        return UInt64(bitPattern: Int64(bitPattern: offset) &+ signed * 4)
    }

    static func anyConditionalTarget(instruction: UInt32, at offset: UInt64) -> UInt64? {
        conditionalTarget(instruction: instruction, at: offset)
            ?? testBranchTarget(instruction: instruction, at: offset)
    }

    static func isReturn(_ instruction: UInt32) -> Bool {
        // Plain RET plus the arm64e authenticated return forms RETAA/RETAB.
        instruction == 0xD65F_03C0  // RET
            || instruction == 0xD65F_0BFF // RETAA
            || instruction == 0xD65F_0FFF // RETAB
    }

    // MARK: - Function boundaries

    static let pacibsp: UInt32 = 0xD503_237F
    static let btiC: UInt32 = 0xD503_245F

    /// The address a `BL` actually targets for the function whose prologue is
    /// at `prologue`.
    ///
    /// iOS 27 RC `24A435` enabled Branch Target Identification for the
    /// kernelcache: about 88000 of its functions place a `BTI C` landing pad one
    /// word ahead of `PACIBSP`, where beta 4 `24A5390f` has none at all. A call
    /// therefore lands on the pad, not on the prologue, and any window measured
    /// from a call target is one instruction adrift. Reading the pad back from
    /// the prologue keeps a single rule working on both builds, because on a
    /// build without pads this returns `prologue` unchanged.
    static func functionEntry(forPrologue prologue: UInt64, in image: BinaryImage) -> UInt64 {
        guard prologue >= 4, (try? image.readUInt32(at: prologue - 4)) == btiC else {
            return prologue
        }
        return prologue - 4
    }

    /// Where a two-instruction entry stub must start.
    ///
    /// `functionEntry` is the right answer for boundary arithmetic, but it is
    /// the wrong place to *write*. On a BTI build the entry is a `BTI C` landing
    /// pad, and a stub written over it removes the only legal target for every
    /// indirect branch to that function. Writing from the prologue instead
    /// leaves `bti c; <stub>`, which stays reachable both ways.
    ///
    /// Verified against RC `24A435`: the AMFI launch-constraint function at file
    /// offset `0x1f00bb4` has zero direct branch xrefs and one address-taken
    /// reference, so it is reached only indirectly and must keep its pad.
    ///
    /// The pad is only recognised when a `PACIBSP` prologue follows it. That
    /// distinction matters and is not cosmetic. A `BTI C` in front of a prologue
    /// is a landing pad the compiler emitted for an indirect-branch target. A
    /// bare `BTI C` that begins a PAC-less leaf is the function's own first
    /// instruction, and skipping it would silently shift the stub into the body.
    /// Beta 4 `24A5390f` contains exactly one such leaf,
    /// `performLoggingLevelQueryGated` (`bti c; cbz x1; …`), which keeps its
    /// historical two-word stub and so keeps matching the independent Python
    /// `apply_patches.py` reference byte for byte.
    static func stubStart(atEntry entry: UInt64, in image: BinaryImage) -> UInt64 {
        guard (try? image.readUInt32(at: entry)) == btiC,
              (try? image.readUInt32(at: entry + 4)) == pacibsp
        else { return entry }
        return entry + 4
    }

    /// Nearest function entry at or before `offset`, or nil within `limit`.
    ///
    /// `PACIBSP` stays the landmark. A bare `BTI C` is deliberately not treated
    /// as a boundary: the same encoding marks indirect-branch landing pads
    /// inside a function, so scanning for it would cut windows short, which is
    /// the opposite and more dangerous failure.
    static func functionStart(
        beforeOrAt offset: UInt64,
        in image: BinaryImage,
        layout: MachOLayout,
        limit: UInt64 = 0x4000
    ) -> UInt64? {
        guard let range = layout.executableFileRanges.first(where: { $0.contains(offset) }) else {
            return nil
        }
        let floor = max(range.lowerBound, offset - min(offset - range.lowerBound, limit))
        var cursor = offset & ~UInt64(3)
        while cursor >= floor + 4 {
            if (try? image.readUInt32(at: cursor)) == pacibsp {
                return functionEntry(forPrologue: cursor, in: image)
            }
            cursor -= 4
        }
        return nil
    }

    /// Next function entry strictly after `start`, bounded by `limit` and the
    /// containing executable segment.
    ///
    /// When `start` is a `BTI C` pad, the `PACIBSP` four bytes later belongs to
    /// the same function and must not be reported as the next one. Skipping it
    /// is what keeps a scan window from collapsing to nothing.
    static func nextFunctionStart(
        after start: UInt64,
        in image: BinaryImage,
        layout: MachOLayout,
        limit: UInt64 = 0x2000
    ) -> UInt64 {
        guard let range = layout.executableFileRanges.first(where: { $0.contains(start) }) else {
            return start + limit
        }
        let end = min(range.upperBound, start + limit)
        var cursor = start + 4
        while cursor < end {
            if (try? image.readUInt32(at: cursor)) == pacibsp {
                let entry = functionEntry(forPrologue: cursor, in: image)
                if entry > start { return entry }
            }
            cursor += 4
        }
        return end
    }
}

final class ARM64Disassembler {
    private let capstone: Disassembler

    init() throws {
        capstone = try Disassembler(arch: CS_ARCH_AARCH64, mode: CS_MODE_LITTLE_ENDIAN)
        // Operand details are disabled by default in Capstone. The resolver
        // validates registers and memory operands, not only mnemonic strings.
        capstone.detail = true
    }

    func instructions(in image: BinaryImage, offset: UInt64, count: Int) throws -> [Instruction] {
        let bytes = try image.bytes(at: offset, count: count)
        let instructions = capstone.disassemble(code: bytes, address: offset)
        guard !instructions.isEmpty else {
            throw PatchfinderError.disassemblyFailed(offset: offset, length: count)
        }
        return instructions
    }

    func registerName(of instruction: Instruction, operandAt index: Int) -> String? {
        guard let operands = instruction.aarch64?.operands, operands.indices.contains(index) else {
            return nil
        }
        return capstone.registerName(UInt32(operands[index].reg.rawValue))
    }

    func memoryBaseName(of instruction: Instruction, operandAt index: Int) -> String? {
        guard let operands = instruction.aarch64?.operands, operands.indices.contains(index) else {
            return nil
        }
        return capstone.registerName(UInt32(operands[index].mem.base.rawValue))
    }
}
