import Foundation

/// Bridges the `24B156` FairPlayIOKit `SendFPMessage` AOCP policy query
/// (`0x708616208c871d43`, also `op 0x1b6e`) on `22H390` hybrid boots.
///
/// Live Round 15 diagnostic boot on `iPhone11,6` (`d331pap`) confirmed that
/// every Apple Music lossless failure (1,353 CoreMediaErrorDomain hits, zero
/// other codes) hits the missing `0x708616208c871d43` BST leaf at
/// `0xfffffff00971f768`.
///
/// Semantics verified statically in `24B156` `com.apple.driver.FairPlayIOKit`
/// (`0xfffffff009536778` -> `0xfffffff00956cbe8`):
/// - Pure read-only, non-cryptographic policy status query.
/// - Returns a 12-byte TLV at response offset `+0x1c` (`outlen1 = 40`,
///   `outlen2 = 48`): `BE16(0xe257) || BE16(0x0008) || LE64(enum)`.
/// - On `22H390`, kernel AOCP does not exist (`0x0051e5a5f4a5fe8d`, "AOCP
///   active", must NEVER be returned). This shim returns the honest non-AOCP
///   context enum `0x8b7c14b14a36d434`.
///
/// Reuses `22H390`'s untouched `SendFPMessage` response builder and genuine
/// `sel 0x6` tunnel encryption (`Pass1` + `Pass2` CBC) without reimplementing
/// cryptography:
/// 1. Site A (`0xfffffff00971f768`, `mov x17, #0x425; braa x9, x17`): only
///    when `[x25,#0x30] == 0x19e0f0addd939a7f` (`0x708616208c871d43 ^ mask`),
///    enters `0xfffffff0096dc82c` (`0xae7b`) with `x25 = 0x42a` to allocate
///    the `0xc00`-byte response buffer and generate the `0x1c`-byte prefix.
/// 2. Site B (`0xfffffff0096fc370`, `sub w8, w4, #0x3cf`, keeping `bti j` at
///    `0x96fc36c` intact): only when `[[sp,#0x1618],#0x30] ==
///    0x19e0f0addd939a7f`, masks the 12-byte TLV into `dst + 0x1c .. +0x27`
///    using `22H390`'s own byte mask (`[sp,#0x13b0/13b8/13c0]`, `[sp,#0x1b00]`),
///    sets `w3 = 0x28` (40 B -> 48 B padded), and resumes stock encryption.
///
/// Cave lives in `com.apple.kernel.__TEXT_EXEC,__text` immediately after
/// `KernelHybridFairPlayCreateResolver` (`headSlackWords = 1122`,
/// `tailReserveWords = 50`).
public struct KernelHybridFairPlayAOCPQueryResolver: Sendable {
    public static let name = "kernel-hybrid-fairplay-aocp"

    private static let fairPlayKextID = "com.apple.driver.FairPlayIOKit"

    /// Unique 10-word window ending at `0xfffffff00971f768`
    /// (`mov x17, #0x425; braa x9, x17`) for the `0x708616208c871d43` miss leaf.
    private static let siteAPrefixWords: [UInt32] = [
        0xCA13_0129, 0xEB09_015F, 0x1A9F_17E9, 0x5281_5E0A, 0x1B0A_7D29,
        0x4A0B_0129, 0xF869_DAE9, 0x5298_4CC1, 0x72A4_94C1, 0xF94B_0FF9,
    ]
    private static let siteAOriginalWord: UInt32 = 0xD280_84B1 // mov x17, #0x425
    private static let siteABranchWord: UInt32 = 0xD71F_0931   // braa x9, x17

    /// Unique 8-word window ending at `0xfffffff0096fc370` (includes `bti j`
    /// at `0xfffffff0096fc36c`).
    private static let siteBPrefixWords: [UInt32] = [
        0x4A0A_0129, 0x1B09_7D08, 0x4A17_0108, 0xF868_DB28,
        0xB954_DFEF, 0xD282_1091, 0xD71F_0911, 0xD503_249F,
    ]
    private static let siteBOriginalWord: UInt32 = 0x510F_3C88 // sub w8, w4, #0x3cf
    private static let siteBSuffixWord: UInt32 = 0xB94C_2F41   // ldr w1, [x26, #0xc2c]

    private static let handlerPrologueWords: [UInt32] = [
        0xD503_249F, 0x510A_6B34, 0x5280_5E28, 0x4A08_0288, 0xF868_DAE8,
    ]

    /// `0x708616208c871d43 ^ 0x6966e68d5114873c`.
    static let maskedQueryOpcode: UInt64 = 0x19E0_F0AD_DD93_9A7F
    /// Truthful non-AOCP context status from `24B156` `0xfffffff00956cbe8`.
    static let nonAOCPStatus: UInt64 = 0x8B7C_14B1_4A36_D434
    /// `22H390` dst-pointer unmask addend (`0x974e354`).
    static let dstUnmaskAddend: UInt64 = 0x86BB_2E54_E75F_EF53

    static let siteAWordCount: UInt64 = 21
    static let headSlackWords: UInt64 = 1122
    static let tailReserveWords: UInt64 = 50
    static let maxTotalWords: UInt64 = 104

    public init() {}

    public func resolve(in image: BinaryImage) throws -> [PatchRecord] {
        let layout = try MachOLayout(image: image)
        let fairPlayText = try FairPlayAOCPSupport.filesetExecutableTextRanges(
            bundleID: Self.fairPlayKextID,
            in: image
        )
        let kernelText = try FairPlayAOCPSupport.normalKernelExecutableRanges(
            in: image,
            layout: layout
        )
        let siteA = try locateSiteA(in: image, layout: layout, ranges: fairPlayText)
        let siteB = try locateSiteB(in: image, layout: layout, ranges: fairPlayText)
        let handler = try locateUnique(
            words: Self.handlerPrologueWords,
            ranges: fairPlayText,
            image: image,
            label: "FairPlayIOKit monotonic-clock SendFPMessage handler"
        )

        guard let handlerVA = layout.virtualAddress(forFileOffset: handler),
              let siteAVA = layout.virtualAddress(forFileOffset: siteA.fileOffset),
              let siteABraaVA = layout.virtualAddress(forFileOffset: siteA.fileOffset + 4),
              let siteBVA = layout.virtualAddress(forFileOffset: siteB.fileOffset),
              let siteBRetVA = layout.virtualAddress(forFileOffset: siteB.fileOffset + 4)
        else {
            throw PatchfinderError.noCandidate("missing VA for FairPlayIOKit AOCP query sites")
        }

        let siteAWord = try image.readUInt32(at: siteA.fileOffset)
        let siteBWord = try image.readUInt32(at: siteB.fileOffset)

        let caveVA: UInt64
        let caveFileOffset: UInt64
        if siteAWord == Self.siteAOriginalWord && siteBWord == Self.siteBOriginalWord {
            caveVA = try FairPlayAOCPSupport.resolvePaddingCave(
                siteAVA: siteAVA,
                siteABraaVA: siteABraaVA,
                handlerVA: handlerVA,
                siteBVA: siteBVA,
                siteBRetVA: siteBRetVA,
                in: image,
                layout: layout,
                ranges: kernelText
            )
            guard let offset = layout.fileOffset(forVirtualAddress: caveVA) else {
                throw PatchfinderError.noCandidate("missing file offset for FairPlayIOKit AOCP shim cave")
            }
            caveFileOffset = offset
        } else if let targetA = ARM64.directBranchTarget(instruction: siteAWord, at: siteAVA),
                  let targetB = ARM64.directBranchTarget(instruction: siteBWord, at: siteBVA),
                  targetB == targetA + Self.siteAWordCount * 4,
                  let offset = layout.fileOffset(forVirtualAddress: targetA) {
            caveVA = targetA
            caveFileOffset = offset
        } else {
            throw PatchfinderError.noCandidate(
                "unexpected FairPlayIOKit AOCP branch words: \(siteAWord.hex), \(siteBWord.hex)"
            )
        }

        let shimWords = try FairPlayAOCPSupport.buildCombinedShim(
            caveVA: caveVA,
            handlerVA: handlerVA,
            siteABraaVA: siteABraaVA,
            siteBRetVA: siteBRetVA
        )
        guard UInt64(shimWords.count) <= Self.maxTotalWords else {
            throw PatchfinderError.invalidFixture("FairPlay AOCP shim exceeds max cave words")
        }
        for (index, expected) in shimWords.enumerated() {
            let actual = try image.readUInt32(at: caveFileOffset + UInt64(index * 4))
            guard actual == 0 || actual == expected else {
                throw PatchfinderError.noCandidate(
                    "hybrid FairPlay AOCP cave word \(index) mismatch: \(actual.hex) != 0/\(expected.hex)"
                )
            }
        }
        return try makeRecords(
            siteAOffset: siteA.fileOffset,
            siteAVA: siteAVA,
            siteBOffset: siteB.fileOffset,
            siteBVA: siteBVA,
            caveVA: caveVA,
            caveFileOffset: caveFileOffset,
            shimWords: shimWords
        )
    }

    private func makeRecords(
        siteAOffset: UInt64,
        siteAVA: UInt64,
        siteBOffset: UInt64,
        siteBVA: UInt64,
        caveVA: UInt64,
        caveFileOffset: UInt64,
        shimWords: [UInt32]
    ) throws -> [PatchRecord] {
        let branchA = try FairPlayAOCPSupport.encodeBranchVA(
            from: siteAVA,
            to: caveVA,
            label: "FairPlayIOKit AOCP site A -> shim"
        )
        let siteBShimVA = caveVA + Self.siteAWordCount * 4
        let branchB = try FairPlayAOCPSupport.encodeBranchVA(
            from: siteBVA,
            to: siteBShimVA,
            label: "FairPlayIOKit AOCP site B -> shim"
        )
        var records: [PatchRecord] = []
        records.reserveCapacity(shimWords.count + 2)
        for (index, word) in shimWords.enumerated() {
            var le = word.littleEndian
            let replacement = withUnsafeBytes(of: &le) { Data($0) }
            records.append(PatchRecord(
                id: "kernel.hybrid-fairplay-aocp.shim.\(index)",
                component: "kernelcache",
                offset: caveFileOffset + UInt64(index * 4),
                originalBytes: Data(count: 4),
                replacementBytes: replacement,
                summary: "Install guarded FairPlayIOKit AOCP policy query shim word \(index)/\(shimWords.count).",
                evidence: [
                    "Bridges 24B156 opcode 0x708616208c871d43 (masked \(Self.maskedQueryOpcode.hex))",
                    "Emits honest non-AOCP status \(Self.nonAOCPStatus.hex) under tag 0xe257 (40 B -> 48 B)",
                    "Cave in com.apple.kernel __TEXT_EXEC,__text (headSlack=\(Self.headSlackWords), tailReserve=\(Self.tailReserveWords))",
                ]
            ))
        }
        records.append(PatchRecord(
            id: "kernel.hybrid-fairplay-aocp.site-a",
            component: "kernelcache",
            offset: siteAOffset,
            original: Self.siteAOriginalWord,
            replacement: branchA,
            summary: "Route only 24B156 AOCP policy query opcode 0x708616208c871d43 into 22H390 response path.",
            evidence: [
                "Unique 10-word window before mov x17,#0x425; braa x9,x17 at \(siteAVA.hex)",
                "Non-matching opcodes restore x8/x10/x11/NZCV and replay the untouched braa",
            ]
        ))
        records.append(PatchRecord(
            id: "kernel.hybrid-fairplay-aocp.site-b",
            component: "kernelcache",
            offset: siteBOffset,
            original: Self.siteBOriginalWord,
            replacement: branchB,
            summary: "Replace response TLV at +0x1c with BE16(0xe257)||BE16(0x0008)||LE64(non-AOCP) only for 0x708616208c871d43.",
            evidence: [
                "Unique 8-word window ending at sub w8,w4,#0x3cf (bti j preserved) at \(siteBVA.hex)",
                "Reuses 22H390 native Pass1+Pass2 CBC encryption with w3=0x28 (40 B -> 48 B)",
            ]
        ))
        return records
    }

    private struct Site { let fileOffset: UInt64 }

    private func locateSiteA(
        in image: BinaryImage,
        layout: MachOLayout,
        ranges: [Range<UInt64>]
    ) throws -> Site {
        let hit = try locateUnique(
            words: Self.siteAPrefixWords,
            ranges: ranges,
            image: image,
            label: "FairPlayIOKit AOCP query miss branch"
        )
        let siteOffset = hit + UInt64(Self.siteAPrefixWords.count * 4)
        let braa = try image.readUInt32(at: siteOffset + 4)
        guard braa == Self.siteABranchWord else {
            throw PatchfinderError.invalidFixture("unexpected instruction after AOCP site A: \(braa.hex)")
        }
        guard let siteVA = layout.virtualAddress(forFileOffset: siteOffset) else {
            throw PatchfinderError.noCandidate("missing VA for FairPlayIOKit AOCP site A")
        }
        let word = try image.readUInt32(at: siteOffset)
        if word != Self.siteAOriginalWord,
           ARM64.directBranchTarget(instruction: word, at: siteVA) == nil {
            throw PatchfinderError.invalidFixture("unexpected AOCP site A word: \(word.hex)")
        }
        return Site(fileOffset: siteOffset)
    }

    private func locateSiteB(
        in image: BinaryImage,
        layout: MachOLayout,
        ranges: [Range<UInt64>]
    ) throws -> Site {
        let hit = try locateUnique(
            words: Self.siteBPrefixWords,
            ranges: ranges,
            image: image,
            label: "FairPlayIOKit AOCP response finalize site"
        )
        let siteOffset = hit + UInt64(Self.siteBPrefixWords.count * 4)
        let suffix = try image.readUInt32(at: siteOffset + 4)
        guard suffix == Self.siteBSuffixWord else {
            throw PatchfinderError.invalidFixture("unexpected instruction after AOCP site B: \(suffix.hex)")
        }
        guard let siteVA = layout.virtualAddress(forFileOffset: siteOffset) else {
            throw PatchfinderError.noCandidate("missing VA for FairPlayIOKit AOCP site B")
        }
        let word = try image.readUInt32(at: siteOffset)
        if word != Self.siteBOriginalWord,
           ARM64.directBranchTarget(instruction: word, at: siteVA) == nil {
            throw PatchfinderError.invalidFixture("unexpected AOCP site B word: \(word.hex)")
        }
        return Site(fileOffset: siteOffset)
    }

    private func locateUnique(
        words: [UInt32],
        ranges: [Range<UInt64>],
        image: BinaryImage,
        label: String
    ) throws -> UInt64 {
        let byteCount = UInt64(words.count * 4)
        var hits: [UInt64] = []
        for range in ranges {
            let end = min(range.upperBound, UInt64(image.count))
            guard end >= range.lowerBound + byteCount else { continue }
            var cursor = (range.lowerBound + 3) & ~UInt64(3)
            while cursor + byteCount <= end {
                var matched = true
                for index in 0..<words.count {
                    if try image.readUInt32(at: cursor + UInt64(index * 4)) != words[index] {
                        matched = false
                        break
                    }
                }
                if matched { hits.append(cursor) }
                cursor += 4
            }
        }
        guard hits.count == 1, let hit = hits.first else {
            if hits.isEmpty { throw PatchfinderError.noCandidate(label) }
            throw PatchfinderError.ambiguousCandidate(label, offsets: hits)
        }
        return hit
    }
}

// MARK: - Combined shim and cave helpers

private enum FairPlayAOCPSupport {
    static func buildCombinedShim(
        caveVA: UInt64,
        handlerVA: UInt64,
        siteABraaVA: UInt64,
        siteBRetVA: UInt64
    ) throws -> [UInt32] {
        let shimA = try buildSiteAShim(caveVA: caveVA, handlerVA: handlerVA, braaVA: siteABraaVA)
        let shimBVA = caveVA + UInt64(shimA.count * 4)
        let shimB = try buildSiteBShim(baseVA: shimBVA, retVA: siteBRetVA)
        return shimA + shimB
    }

    static func buildSiteAShim(caveVA: UInt64, handlerVA: UInt64, braaVA: UInt64) throws -> [UInt32] {
        let op = KernelHybridFairPlayAOCPQueryResolver.maskedQueryOpcode
        var words: [UInt32] = [
            0xD100_83FF, // sub sp, sp, #0x20
            0xD53B_4208, // mrs x8, nzcv
            0xA900_2BE8, // stp x8, x10, [sp]
            0xF900_0BEB, // str x11, [sp, #0x10]
            0xF940_1B2A, // ldr x10, [x25, #0x30]
            encMovzX(11, UInt16(op & 0xFFFF)),
            encMovkX(11, UInt16((op >> 16) & 0xFFFF), shift: 16),
            encMovkX(11, UInt16((op >> 32) & 0xFFFF), shift: 32),
            encMovkX(11, UInt16((op >> 48) & 0xFFFF), shift: 48),
            0xEB0B_015F, // cmp x10, x11
            0x5400_0081, // b.ne fallback (+4 words)
            0x9100_83FF, // add sp, sp, #0x20
            0x5280_8559, // movz w25, #0x42a
            0,           // b handler
            0xF940_07EA, // ldr x10, [sp, #8]
            0xF940_0BEB, // ldr x11, [sp, #0x10]
            0xF940_03E8, // ldr x8, [sp]
            0xD51B_4208, // msr nzcv, x8
            0x9100_83FF, // add sp, sp, #0x20
            0xD280_84B1, // mov x17, #0x425
            0,           // b braa
        ]
        words[13] = try encodeBranchVA(from: caveVA + 13 * 4, to: handlerVA, label: "AOCP site A -> handler")
        words[20] = try encodeBranchVA(from: caveVA + 20 * 4, to: braaVA, label: "AOCP site A -> braa")
        guard UInt64(words.count) == KernelHybridFairPlayAOCPQueryResolver.siteAWordCount else {
            throw PatchfinderError.invalidFixture("AOCP site A shim word count mismatch")
        }
        return words
    }

    static func buildSiteBShim(baseVA: UInt64, retVA: UInt64) throws -> [UInt32] {
        let op = KernelHybridFairPlayAOCPQueryResolver.maskedQueryOpcode
        let addend = KernelHybridFairPlayAOCPQueryResolver.dstUnmaskAddend
        let status = KernelHybridFairPlayAOCPQueryResolver.nonAOCPStatus
        var words: [UInt32] = []
        var labels: [String: Int] = [:]
        var fixups: [(idx: Int, kind: String, target: String, reg: UInt32, bit: UInt32)] = []

        func emit(_ w: UInt32) { words.append(w) }
        func mark(_ name: String) { labels[name] = words.count }
        func fix(_ kind: String, _ target: String, reg: UInt32 = 0, bit: UInt32 = 0) {
            fixups.append((words.count, kind, target, reg, bit))
            words.append(0)
        }

        // Save x6..x17 (6 pairs = 0x60) + nzcv at [sp+0x60]; keep 16B alignment.
        emit(0xD101_C3FF) // sub sp, sp, #0x70
        emit(0xA900_1FE6) // stp x6, x7, [sp, #0x00]
        emit(0xA901_27E8) // stp x8, x9, [sp, #0x10]
        emit(0xA902_2FEA) // stp x10, x11, [sp, #0x20]
        emit(0xA903_37EC) // stp x12, x13, [sp, #0x30]
        emit(0xA904_3FEE) // stp x14, x15, [sp, #0x40]
        emit(0xA905_47F0) // stp x16, x17, [sp, #0x50]
        emit(0xD53B_4208) // mrs x8, nzcv
        emit(0xF900_33E8) // str x8, [sp, #0x60]

        // Only rewrite response for 0x708616208c871d43; sp shifted by +0x70.
        emit(encLdrX(10, 31, 0x1688)) // [orig_sp + 0x1618]
        fix("cbz", "restore", reg: 10)
        fix("tbz", "restore", reg: 10, bit: 63)
        emit(encLdrX(10, 10, 0x30))
        emit(encMovzX(11, UInt16(op & 0xFFFF)))
        emit(encMovkX(11, UInt16((op >> 16) & 0xFFFF), shift: 16))
        emit(encMovkX(11, UInt16((op >> 32) & 0xFFFF), shift: 32))
        emit(encMovkX(11, UInt16((op >> 48) & 0xFFFF), shift: 48))
        emit(0xEB0B_015F) // cmp x10, x11
        fix("b.ne", "restore")

        // Compute dst_va = [orig_sp + 0x1b00] + 0x86bb2e54e75fef53.
        emit(encLdrX(13, 31, 0x1B70))
        emit(encMovzX(14, UInt16(addend & 0xFFFF)))
        emit(encMovkX(14, UInt16((addend >> 16) & 0xFFFF), shift: 16))
        emit(encMovkX(14, UInt16((addend >> 32) & 0xFFFF), shift: 32))
        emit(encMovkX(14, UInt16((addend >> 48) & 0xFFFF), shift: 48))
        emit(0x8B0E_01AF) // add x15, x13, x14
        fix("cbz", "restore", reg: 15)
        fix("tbz", "restore", reg: 15, bit: 63)

        // Load 22H390 byte-mask tables from [orig_sp + 0x13b0/13b8/13c0].
        emit(encLdrX(8, 31, 0x1420))
        emit(encLdrX(9, 31, 0x1428))
        emit(encLdrX(10, 31, 0x1430))
        fix("cbz", "restore", reg: 8)
        fix("cbz", "restore", reg: 9)
        fix("cbz", "restore", reg: 10)

        fix("adr", "tlv12", reg: 11)
        emit(0x5280_000C) // movz w12, #0
        emit(0x5297_8830) // movz w16, #0xbc41
        emit(0x72A1_4AD0) // movk w16, #0x0a56, lsl #16
        emit(0x5280_0971) // movz w17, #0x4b

        mark("loop")
        emit(0x1100_71AE) // add w14, w13, #0x1c
        emit(0x0B0C_01CE) // add w14, w14, w12
        emit(0x1B10_7DCE) // mul w14, w14, w16
        emit(0x4A4E_41CE) // eor w14, w14, w14, lsr #16
        emit(0x1B10_7DCE) // mul w14, w14, w16
        emit(0x5318_7DC6) // lsr w6, w14, #24
        emit(0x3866_6927) // ldrb w7, [x9, x6]
        emit(0x4A07_01CE) // eor w14, w14, w7
        emit(0x3866_6907) // ldrb w7, [x8, x6]
        emit(0x4A07_01CE) // eor w14, w14, w7
        emit(0x8B06_0147) // add x7, x10, x6
        emit(0x3940_08E7) // ldrb w7, [x7, #2]
        emit(0x4A07_01CE) // eor w14, w14, w7
        emit(0x1B11_7CC6) // mul w6, w6, w17
        emit(0x4A06_01CE) // eor w14, w14, w6
        emit(0x386C_6967) // ldrb w7, [x11, x12]
        emit(0x4A07_01CE) // eor w14, w14, w7
        emit(0x382C_69EE) // strb w14, [x15, x12]
        emit(0x1100_058C) // add w12, w12, #1
        emit(0x7100_319F) // cmp w12, #12
        fix("b.ne", "loop")

        emit(0x5280_0503) // movz w3, #0x28 (outlen1 = 40 -> outlen2 = 48)

        mark("restore")
        emit(0xF940_33E8) // ldr x8, [sp, #0x60]
        emit(0xD51B_4208) // msr nzcv, x8
        emit(0xA940_1FE6) // ldp x6, x7, [sp, #0x00]
        emit(0xA941_27E8) // ldp x8, x9, [sp, #0x10]
        emit(0xA942_2FEA) // ldp x10, x11, [sp, #0x20]
        emit(0xA943_37EC) // ldp x12, x13, [sp, #0x30]
        emit(0xA944_3FEE) // ldp x14, x15, [sp, #0x40]
        emit(0xA945_47F0) // ldp x16, x17, [sp, #0x50]
        emit(0x9101_C3FF) // add sp, sp, #0x70
        emit(0x510F_3C88) // sub w8, w4, #0x3cf
        emit(try encodeBranchVA(from: baseVA + UInt64(words.count * 4), to: retVA, label: "AOCP site B -> ret"))

        mark("tlv12")
        // BE16(0xe257) || BE16(0x0008) || LE64(0x8b7c14b14a36d434)
        emit(0x0800_57E2)
        emit(UInt32(status & 0xFFFF_FFFF))
        emit(UInt32((status >> 32) & 0xFFFF_FFFF))

        for fx in fixups {
            let fromVA = baseVA + UInt64(fx.idx * 4)
            guard let targetIdx = labels[fx.target] else {
                throw PatchfinderError.invalidFixture("missing label \(fx.target)")
            }
            let toVA = baseVA + UInt64(targetIdx * 4)
            switch fx.kind {
            case "b.ne":
                words[fx.idx] = try encodeBCond(from: fromVA, to: toVA, cond: 1)
            case "cbz":
                words[fx.idx] = try encodeCBZX(from: fromVA, to: toVA, rt: fx.reg)
            case "tbz":
                words[fx.idx] = try encodeTBZX(from: fromVA, to: toVA, bit: fx.bit, rt: fx.reg)
            case "adr":
                words[fx.idx] = try encodeADR(from: fromVA, to: toVA, rd: fx.reg)
            default:
                throw PatchfinderError.invalidFixture("unknown fixup \(fx.kind)")
            }
        }
        return words
    }

    static func resolvePaddingCave(
        siteAVA: UInt64,
        siteABraaVA: UInt64,
        handlerVA: UInt64,
        siteBVA: UInt64,
        siteBRetVA: UInt64,
        in image: BinaryImage,
        layout: MachOLayout,
        ranges: [Range<UInt64>]
    ) throws -> UInt64 {
        let minWords = KernelHybridFairPlayAOCPQueryResolver.headSlackWords
            + KernelHybridFairPlayAOCPQueryResolver.maxTotalWords
            + KernelHybridFairPlayAOCPQueryResolver.tailReserveWords
        var candidates: [(offset: UInt64, words: UInt64)] = []
        for range in ranges {
            var cursor = (range.lowerBound + 3) & ~UInt64(3)
            while cursor + 4 <= range.upperBound {
                if try image.readUInt32(at: cursor) == 0 {
                    let start = cursor
                    var count: UInt64 = 0
                    while cursor + 4 <= range.upperBound, try image.readUInt32(at: cursor) == 0 {
                        count += 1
                        cursor += 4
                    }
                    if count >= minWords, start > range.lowerBound {
                        candidates.append((start, count))
                    }
                } else {
                    cursor += 4
                }
            }
        }
        candidates.sort { $0.words == $1.words ? $0.offset < $1.offset : $0.words > $1.words }
        for candidate in candidates {
            let caveOffset = candidate.offset + KernelHybridFairPlayAOCPQueryResolver.headSlackWords * 4
            guard let caveVA = layout.virtualAddress(forFileOffset: caveOffset) else { continue }
            let caveEnd = caveOffset + KernelHybridFairPlayAOCPQueryResolver.maxTotalWords * 4
            guard caveEnd <= candidate.offset + candidate.words * 4,
                  caveEnd <= UInt64(image.count)
            else { continue }
            let shimBVA = caveVA + KernelHybridFairPlayAOCPQueryResolver.siteAWordCount * 4
            let ok = (try? encodeBranchVA(from: siteAVA, to: caveVA, label: "a")) != nil
                && (try? encodeBranchVA(from: caveVA + 13 * 4, to: handlerVA, label: "h")) != nil
                && (try? encodeBranchVA(from: caveVA + 20 * 4, to: siteABraaVA, label: "rA")) != nil
                && (try? encodeBranchVA(from: siteBVA, to: shimBVA, label: "b")) != nil
                && (try? encodeBranchVA(from: shimBVA, to: siteBRetVA, label: "rB")) != nil
            if ok { return caveVA }
        }
        throw PatchfinderError.noCandidate("reachable main-kernel zero cave for hybrid FairPlay AOCP shim")
    }

    static func encodeBranchVA(from: UInt64, to: UInt64, label: String) throws -> UInt32 {
        guard let word = ARM64.encodeDirectBranch(link: false, instructionOffset: from, target: to) else {
            throw PatchfinderError.noCandidate("branch out of range for \(label): \(from.hex) -> \(to.hex)")
        }
        return word
    }

    private static func encMovzX(_ rd: UInt32, _ imm: UInt16) -> UInt32 {
        0xD280_0000 | (UInt32(imm) << 5) | (rd & 0x1F)
    }

    private static func encMovkX(_ rd: UInt32, _ imm: UInt16, shift: UInt32) -> UInt32 {
        0xF280_0000 | (((shift / 16) & 3) << 21) | (UInt32(imm) << 5) | (rd & 0x1F)
    }

    private static func encLdrX(_ rt: UInt32, _ rn: UInt32, _ offset: UInt32) -> UInt32 {
        precondition(offset % 8 == 0 && offset <= 32760)
        return 0xF940_0000 | ((offset / 8) << 10) | ((rn & 0x1F) << 5) | (rt & 0x1F)
    }

    private static func encodeBCond(from: UInt64, to: UInt64, cond: UInt32) throws -> UInt32 {
        let diff = Int64(bitPattern: to &- from)
        guard diff % 4 == 0, diff >= -(1 << 20), diff < (1 << 20) else {
            throw PatchfinderError.noCandidate("b.cond out of range: \(from.hex) -> \(to.hex)")
        }
        let imm19 = UInt32(truncatingIfNeeded: diff >> 2) & 0x7FFFF
        return 0x5400_0000 | (imm19 << 5) | (cond & 0xF)
    }

    private static func encodeCBZX(from: UInt64, to: UInt64, rt: UInt32) throws -> UInt32 {
        let diff = Int64(bitPattern: to &- from)
        guard diff % 4 == 0, diff >= -(1 << 20), diff < (1 << 20) else {
            throw PatchfinderError.noCandidate("cbz out of range: \(from.hex) -> \(to.hex)")
        }
        let imm19 = UInt32(truncatingIfNeeded: diff >> 2) & 0x7FFFF
        return 0xB400_0000 | (imm19 << 5) | (rt & 0x1F)
    }

    private static func encodeTBZX(from: UInt64, to: UInt64, bit: UInt32, rt: UInt32) throws -> UInt32 {
        let diff = Int64(bitPattern: to &- from)
        guard diff % 4 == 0, diff >= -(1 << 15), diff < (1 << 15) else {
            throw PatchfinderError.noCandidate("tbz out of range: \(from.hex) -> \(to.hex)")
        }
        let b5 = (bit >> 5) & 1
        let b40 = bit & 0x1F
        let imm14 = UInt32(truncatingIfNeeded: diff >> 2) & 0x3FFF
        return (b5 << 31) | 0x3600_0000 | (b40 << 19) | (imm14 << 5) | (rt & 0x1F)
    }

    private static func encodeADR(from: UInt64, to: UInt64, rd: UInt32) throws -> UInt32 {
        let diff = Int64(bitPattern: to &- from)
        guard diff >= -(1 << 20), diff < (1 << 20) else {
            throw PatchfinderError.noCandidate("adr out of range: \(from.hex) -> \(to.hex)")
        }
        let raw = UInt32(truncatingIfNeeded: diff)
        let immlo = raw & 3
        let immhi = (raw >> 2) & 0x7FFFF
        return (immlo << 29) | 0x1000_0000 | (immhi << 5) | (rd & 0x1F)
    }

    static func filesetExecutableTextRanges(bundleID: String, in image: BinaryImage) throws -> [Range<UInt64>] {
        let entryOff = try findFilesetEntryOffset(bundleID: bundleID, in: image)
        let commandCount = try image.readUInt32(at: entryOff + 16)
        var commandOffset = entryOff + 32
        var ranges: [Range<UInt64>] = []
        for _ in 0..<commandCount {
            guard commandOffset + 8 <= UInt64(image.count) else { break }
            let cmd = try image.readUInt32(at: commandOffset)
            let cmdSize = UInt64(try image.readUInt32(at: commandOffset + 4))
            guard cmdSize >= 8, commandOffset + cmdSize <= UInt64(image.count) else { break }
            if cmd == 0x19, cmdSize >= 72,
               try readFixedString(at: commandOffset + 8, maxLen: 16, in: image) == "__TEXT_EXEC" {
                let sectionCount = try image.readUInt32(at: commandOffset + 64)
                var sectionOffset = commandOffset + 72
                for _ in 0..<sectionCount {
                    guard sectionOffset + 80 <= commandOffset + cmdSize else { break }
                    let sectionName = try readFixedString(at: sectionOffset, maxLen: 16, in: image)
                    let size = try image.readUInt64(at: sectionOffset + 40)
                    let fileOffset = UInt64(try image.readUInt32(at: sectionOffset + 48))
                    if sectionName == "__text", size > 0, fileOffset + size <= UInt64(image.count) {
                        ranges.append(fileOffset..<(fileOffset + size))
                    }
                    sectionOffset += 80
                }
            }
            commandOffset += cmdSize
        }
        guard !ranges.isEmpty else {
            throw PatchfinderError.noCandidate("missing __TEXT_EXEC,__text in \(bundleID)")
        }
        return ranges
    }

    static func normalKernelExecutableRanges(in image: BinaryImage, layout: MachOLayout) throws -> [Range<UInt64>] {
        let commandCount = Int(try image.readUInt32(at: 16))
        var commandOffset: UInt64 = 32
        var kernelOffset: UInt64?
        for _ in 0..<commandCount {
            let cmd = try image.readUInt32(at: commandOffset)
            let cmdSize = UInt64(try image.readUInt32(at: commandOffset + 4))
            guard cmdSize >= 8 else { break }
            if cmd == 0x8000_0035, cmdSize >= 28 {
                let fileOffset = try image.readUInt64(at: commandOffset + 16)
                let nameOffset = UInt64(try image.readUInt32(at: commandOffset + 24))
                if nameOffset < cmdSize {
                    let raw = try image.bytes(at: commandOffset + nameOffset, count: Int(cmdSize - nameOffset))
                    if String(decoding: raw.prefix { $0 != 0 }, as: UTF8.self) == "com.apple.kernel" {
                        kernelOffset = fileOffset
                        break
                    }
                }
            }
            commandOffset += cmdSize
        }
        guard let kernelHeader = kernelOffset else { return layout.executableFileRanges }
        let innerCount = Int(try image.readUInt32(at: kernelHeader + 16))
        var innerOffset = kernelHeader + 32
        var ranges: [Range<UInt64>] = []
        for _ in 0..<innerCount {
            let cmd = try image.readUInt32(at: innerOffset)
            let cmdSize = UInt64(try image.readUInt32(at: innerOffset + 4))
            guard cmdSize >= 8 else { break }
            if cmd == 0x19, cmdSize >= 72 {
                let rawName = try image.bytes(at: innerOffset + 8, count: 16)
                let segName = String(decoding: rawName.prefix { $0 != 0 }, as: UTF8.self)
                let fileOffset = try image.readUInt64(at: innerOffset + 40)
                let fileSize = try image.readUInt64(at: innerOffset + 48)
                let prot = try image.readUInt32(at: innerOffset + 60)
                if segName == "__TEXT_EXEC", (prot & 0x4) != 0, fileSize > 0 {
                    ranges.append(fileOffset..<(fileOffset + fileSize))
                }
            }
            innerOffset += cmdSize
        }
        return ranges.isEmpty ? layout.executableFileRanges : ranges
    }

    private static func findFilesetEntryOffset(bundleID: String, in image: BinaryImage) throws -> UInt64 {
        guard UInt64(image.count) >= 32 else {
            throw PatchfinderError.invalidFixture("image too small for Mach-O header")
        }
        let commandCount = Int(try image.readUInt32(at: 16))
        var commandOffset: UInt64 = 32
        var hits: [UInt64] = []
        for _ in 0..<commandCount {
            guard commandOffset + 8 <= UInt64(image.count) else { break }
            let cmd = try image.readUInt32(at: commandOffset)
            let cmdSize = UInt64(try image.readUInt32(at: commandOffset + 4))
            guard cmdSize >= 8, commandOffset + cmdSize <= UInt64(image.count) else { break }
            if cmd == 0x8000_0035, cmdSize >= 28 {
                let fileOffset = try image.readUInt64(at: commandOffset + 16)
                let nameOffset = UInt64(try image.readUInt32(at: commandOffset + 24))
                if nameOffset < cmdSize {
                    let raw = try image.bytes(at: commandOffset + nameOffset, count: Int(cmdSize - nameOffset))
                    if String(decoding: raw.prefix { $0 != 0 }, as: UTF8.self) == bundleID {
                        hits.append(fileOffset)
                    }
                }
            }
            commandOffset += cmdSize
        }
        guard hits.count == 1, let hit = hits.first else {
            if hits.isEmpty { throw PatchfinderError.noCandidate("LC_FILESET_ENTRY \(bundleID)") }
            throw PatchfinderError.ambiguousCandidate("LC_FILESET_ENTRY \(bundleID)", offsets: hits)
        }
        return hit
    }

    private static func readFixedString(at offset: UInt64, maxLen: Int, in image: BinaryImage) throws -> String {
        let bytes = try image.bytes(at: offset, count: maxLen)
        return String(decoding: bytes.prefix { $0 != 0 }, as: UTF8.self)
    }
}
