import Foundation

/// Forces the inlined copies of `developer_mode_state()` to report enabled in
/// the 22H390 hybrid boot kernel (`boot-hybrid-sep`).
///
/// `KernelAMFIResolver` already rewrites the unique out-of-line
/// `developer_mode_state()` helper to `mov w0, #1; ret`. XNU is built with
/// cross-TU optimization, so several callers inline that helper and read the
/// `developer_mode_enabled` shared pointer directly. `exception_deliver` is one
/// of them: with the real byte still zero it takes the "developer mode off"
/// branch, which hands out read-only task/thread ports in the exception
/// message. debugserver compares those against the control ports from
/// `task_for_pid`/`task_threads`, rejects the exception, auto-resumes with no
/// thread actions, and crashes in `MachThread::ThreadWillResume` on a NULL
/// action pointer.
///
/// Discovery is semantic, not offset based:
/// 1. Find the existing out-of-line accessor by the same shared-pointer
///    byte-load shape `KernelAMFIResolver` matches.
/// 2. Decode its ADRP+LDR pair to recover the address of the
///    `developer_mode_enabled` pointer variable.
/// 3. Patch every `ADRP+LDR Xp, [developer_mode_enabled]` followed by
///    `CBZ/CBNZ Xp, ...` and `LDRB Wt, [Xp]` so the byte load becomes
///    `mov Wt, #1`. Loads into `wzr` do not test a value and are left alone.
public struct KernelHybridDeveloperModeResolver: Sendable {
    public static let name = "kernel-hybrid-developer-mode"

    public init() {}

    private struct InlineMatch {
        let offset: UInt64
        let word: UInt32
        let destination: UInt32
        let pointerRegister: UInt32
    }

    public func resolve(in image: BinaryImage) throws -> [PatchRecord] {
        let layout = try MachOLayout(image: image)
        let ranges = layout.executableFileRanges
        guard !ranges.isEmpty else {
            throw PatchfinderError.missingAnchor("executable text ranges")
        }

        let accessorStart = try locateAccessor(in: image, layout: layout, ranges: ranges)
        let pointerVA = try developerModePointerAddress(
            at: accessorStart,
            in: image,
            layout: layout
        )

        var matches: [InlineMatch] = []
        for range in ranges {
            let rangeEnd = min(range.upperBound, UInt64(image.count))
            var cursor = (range.lowerBound + 3) & ~UInt64(3)
            while cursor + 16 <= rangeEnd {
                if cursor != accessorStart,
                   let match = try inlineCheck(
                       at: cursor,
                       in: image,
                       layout: layout,
                       pointerVA: pointerVA
                   ) {
                    matches.append(match)
                }
                cursor += 4
            }
        }

        guard !matches.isEmpty else {
            throw PatchfinderError.noCandidate("inlined developer_mode_state checks")
        }
        matches.sort { $0.offset < $1.offset }
        guard Set(matches.map(\.offset)).count == matches.count else {
            throw PatchfinderError.overlappingPatches(offset: matches[0].offset)
        }

        return try matches.enumerated().map { index, match in
            guard let replacement = ARM64.encodeMOVZ32(
                destination: match.destination,
                immediate: 1
            ) else {
                throw PatchfinderError.invalidFixture("invalid MOVZ destination w\(match.destination)")
            }
            return PatchRecord(
                id: "kernel.hybrid-developer-mode.inline.\(index)",
                component: "kernelcache",
                offset: match.offset,
                original: match.word,
                replacement: replacement,
                summary: "Report inlined developer-mode read as enabled (site \(index + 1)/\(matches.count))",
                evidence: [
                    "x\(match.pointerRegister) loaded from developer_mode_enabled pointer at \(pointerVA.hex)",
                    "CBZ/CBNZ x\(match.pointerRegister) followed by LDRB w\(match.destination), [x\(match.pointerRegister)]",
                    "replaces the inlined byte load with mov w\(match.destination), #1",
                ]
            )
        }
    }

    /// Same six-instruction shape `KernelAMFIResolver.developerModeStub` uses:
    /// ADRP x8,<page>; LDR x8,[x8,#imm]; CBZ x8,<nil>; LDRB w8,[x8];
    /// AND w0,w8,#1; RET.
    private func locateAccessor(
        in image: BinaryImage,
        layout: MachOLayout,
        ranges: [Range<UInt64>]
    ) throws -> UInt64 {
        var hits: [UInt64] = []
        for range in ranges {
            let rangeEnd = min(range.upperBound, UInt64(image.count))
            var offset = (range.lowerBound + 3) & ~UInt64(3)
            while offset + 24 <= rangeEnd {
                let words = try (0..<6).map { try image.readUInt32(at: offset + UInt64($0 * 4)) }
                let isAdrpX8 = words[0] & 0x9F00_001F == 0x9000_0008
                let isLdrX8FromX8 = words[1] & 0xFFC0_03FF == 0xF940_0108
                let isCbzX8 = words[2] & 0xFF00_001F == 0xB400_0008
                let isLdrbW8FromX8 = words[3] & 0xFFC0_03FF == 0x3940_0108
                let isAndW0W8One = words[4] == 0x1200_0100
                if isAdrpX8, isLdrX8FromX8, isCbzX8,
                   isLdrbW8FromX8, isAndW0W8One, ARM64.isReturn(words[5]) {
                    hits.append(offset)
                }
                offset += 4
            }
        }
        guard let match = hits.only else {
            if hits.isEmpty {
                throw PatchfinderError.noCandidate("developer_mode_state")
            }
            throw PatchfinderError.ambiguousCandidate("developer_mode_state", offsets: hits)
        }
        return match
    }

    private func developerModePointerAddress(
        at accessorStart: UInt64,
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> UInt64 {
        guard let startVA = layout.virtualAddress(forFileOffset: accessorStart) else {
            throw PatchfinderError.invalidFixture(
                "developer_mode_state accessor is outside mapped segments"
            )
        }
        let adrp = try image.readUInt32(at: accessorStart)
        let ldr = try image.readUInt32(at: accessorStart + 4)
        let page = ARM64.adrpTarget(instruction: adrp, at: startVA)
        let ldrByteOffset = UInt64((ldr >> 10) & 0xFFF) * 8
        return page &+ ldrByteOffset
    }

    private func inlineCheck(
        at cursor: UInt64,
        in image: BinaryImage,
        layout: MachOLayout,
        pointerVA: UInt64
    ) throws -> InlineMatch? {
        let adrp = try image.readUInt32(at: cursor)
        guard adrp & 0x9F00_0000 == 0x9000_0000, // ADRP
              let cursorVA = layout.virtualAddress(forFileOffset: cursor)
        else { return nil }

        let ldr = try image.readUInt32(at: cursor + 4)
        // LDR Xt,[Xn,#imm12*8], same width class as the accessor's first pair.
        guard ldr & 0xFFC0_0000 == 0xF940_0000 else { return nil }
        let adrpRegister = adrp & 0x1F
        let baseRegister = (ldr >> 5) & 0x1F
        let pointerRegister = ldr & 0x1F
        guard baseRegister == adrpRegister, pointerRegister != 31 else { return nil }
        let ldrByteOffset = UInt64((ldr >> 10) & 0xFFF) * 8
        guard ARM64.adrpTarget(instruction: adrp, at: cursorVA) &+ ldrByteOffset == pointerVA else {
            return nil
        }

        // The pointer is nil-checked before the byte load. It must be the
        // 64-bit CBZ/CBNZ form; the branch destination is irrelevant because
        // the load is only reached when the pointer is valid.
        let cbz = try image.readUInt32(at: cursor + 8)
        guard cbz & 0x7E00_0000 == 0x3400_0000, // CBZ/CBNZ
              cbz & 0x8000_0000 != 0, // 64-bit
              cbz & 0x1F == pointerRegister
        else { return nil }

        let ldrb = try image.readUInt32(at: cursor + 12)
        guard ldrb & 0xFFC0_0000 == 0x3940_0000, // LDRB Wt,[Xn,#imm12]
              (ldrb >> 5) & 0x1F == pointerRegister,
              (ldrb >> 10) & 0xFFF == 0
        else { return nil }
        let destination = ldrb & 0x1F
        guard destination != 31 else { return nil } // dead probe into wzr, not a test

        return InlineMatch(offset: cursor + 12, word: ldrb, destination: destination, pointerRegister: pointerRegister)
    }
}

private extension Collection {
    var only: Element? { count == 1 ? first : nil }
}
