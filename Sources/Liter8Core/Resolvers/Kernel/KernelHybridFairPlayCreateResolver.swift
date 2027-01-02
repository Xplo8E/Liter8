import Foundation

/// Bridges the `24B156` FairPlayIOKit `SendFPMessage` create-handle opcode
/// (`0xf4272de7756d1401`) to the self-contained `22H390` monotonic-clock
/// handler (`0xae7bfed0b1336992`) in the hybrid boot kernel.
///
/// The `24B156` `lskdd` sends a 48-byte encrypted `SendFPMessage` request whose
/// opcode is absent from the `22H390` FairPlayIOKit opcode tree. The `22H390`
/// handler for `0xae7bfed0b1336992` is stateless, needs no input attributes,
/// and returns `status = 0`, output lengths `(36, 48)`, and an 8-byte opaque
/// value — the same wire shape the `24B156` create-handle request consumes.
///
/// `0xfffffff00973ff20` is a shared state-machine block reached by every
/// opcode, so patch there would corrupt known handlers. The unique
/// `0xf4272de7756d1401` miss branch instead reaches the block at
/// `0xfffffff0096f7b2c`, after restoring its workspace pointer into `x25`.
/// Only that branch is intercepted:
///
/// - `x25` is the request workspace, so `[x25,#0x30]` is the masked opcode.
/// - On the create opcode, only `x25 = 0x42a` differs from the handler's
///   live-in entry state (verified statically and by emulation).
/// - On every other opcode, the stub restores all scratch registers and NZCV
///   and replays the original `mov x17, #0x425` before the untouched
///   authenticated branch, preserving all existing paths.
/// - The original `bti j` at the shared block stays intact.
///
/// The cave lives in the main kernel `__TEXT_EXEC,__text` zero padding at a
/// slot disjoint from the other hybrid shims (`headSlackWords = 1100`,
/// `tailReserveWords = 90`).
///
/// Static evidence: `docs/research/ROUND13_MUSIC_FAIRPLAY_42650_LIVE.md` and
/// the Round 13 FairPlayIOKit opcode survey. Device validation is required
/// before treating Music lossless playback as fixed.
public struct KernelHybridFairPlayCreateResolver: Sendable {
    public static let name = "kernel-hybrid-fairplay-create"

    private static let fairPlayKextID = "com.apple.driver.FairPlayIOKit"

    /// Unique instruction window ending at the `0xf4272de7756d1401` miss
    /// branch's `mov x17, #0x425; braa x9, x17` pair.
    private static let sitePrefixWords: [UInt32] = [
        0x1105_01B3, 0xCA0B_0269, 0xEB09_015F, 0x1A9F_17E9, 0x1114_718A,
        0x1B0A_7D29, 0x4A0D_0129, 0xF869_DAE9, 0x5298_4CC1, 0x72A4_94C1,
        0xF94B_0FF9,
    ]
    private static let siteOriginalWord: UInt32 = 0xD280_84B1 // mov x17, #0x425
    private static let siteBranchWord: UInt32 = 0xD71F_0931   // braa x9, x17

    private static let handlerPrologueWords: [UInt32] = [
        0xD503_249F, 0x510A_6B34, 0x5280_5E28, 0x4A08_0288, 0xF868_DAE8,
    ]
    private static let maskedCreateOpcode: UInt64 = 0x9D41_CB6A_2479_933D

    static let codeWordCount: UInt64 = 21
    static let shimWordCount: UInt64 = 21
    static let headSlackWords: UInt64 = 1100
    static let tailReserveWords: UInt64 = 90

    public init() {}

    public func resolve(in image: BinaryImage) throws -> [PatchRecord] {
        let layout = try MachOLayout(image: image)
        let fairPlayText = try FairPlayCreateSupport.filesetExecutableTextRanges(
            bundleID: Self.fairPlayKextID,
            in: image
        )
        let kernelText = try FairPlayCreateSupport.normalKernelExecutableRanges(
            in: image,
            layout: layout
        )
        let site = try locateSite(in: image, layout: layout, ranges: fairPlayText)
        let handler = try locateUnique(
            words: Self.handlerPrologueWords,
            ranges: fairPlayText,
            image: image,
            label: "FairPlayIOKit monotonic-clock SendFPMessage handler"
        )

        guard let handlerVA = layout.virtualAddress(forFileOffset: handler),
              let braaVA = layout.virtualAddress(forFileOffset: site.fileOffset + 4),
              let siteVA = layout.virtualAddress(forFileOffset: site.fileOffset)
        else {
            throw PatchfinderError.noCandidate("missing VA for FairPlayIOKit create branch")
        }
        let siteWord = try image.readUInt32(at: site.fileOffset)

        let caveVA: UInt64
        let caveFileOffset: UInt64
        if siteWord == Self.siteOriginalWord {
            caveVA = try FairPlayCreateSupport.resolvePaddingCave(
                siteVA: siteVA,
                handlerVA: handlerVA,
                braaVA: braaVA,
                in: image,
                layout: layout,
                ranges: kernelText
            )
            guard let offset = layout.fileOffset(forVirtualAddress: caveVA) else {
                throw PatchfinderError.noCandidate("missing file offset for FairPlayIOKit shim cave")
            }
            caveFileOffset = offset
        } else if let target = ARM64.directBranchTarget(instruction: siteWord, at: siteVA),
                  let offset = layout.fileOffset(forVirtualAddress: target) {
            caveVA = target
            caveFileOffset = offset
        } else {
            throw PatchfinderError.noCandidate("unexpected FairPlayIOKit create branch word \(siteWord.hex)")
        }

        let shim = try FairPlayCreateSupport.buildShim(
            caveVA: caveVA,
            handlerVA: handlerVA,
            braaVA: braaVA
        )
        for (index, expected) in shim.words.enumerated() {
            let actual = try image.readUInt32(at: caveFileOffset + UInt64(index * 4))
            guard actual == 0 || actual == expected else {
                throw PatchfinderError.noCandidate(
                    "hybrid FairPlay cave word \(index) mismatch: \(actual.hex) != 0/\(expected.hex)"
                )
            }
        }
        return try makeRecords(
            site: site,
            siteVA: siteVA,
            caveVA: caveVA,
            caveFileOffset: caveFileOffset,
            shim: shim
        )
    }

    private func makeRecords(
        site: Site,
        siteVA: UInt64,
        caveVA: UInt64,
        caveFileOffset: UInt64,
        shim: FairPlayCreateSupport.BuiltShim
    ) throws -> [PatchRecord] {
        let branchWord = try FairPlayCreateSupport.encodeBranchVA(
            from: siteVA,
            to: caveVA,
            label: "FairPlayIOKit create branch to shim"
        )
        var records: [PatchRecord] = []
        records.reserveCapacity(Int(Self.shimWordCount) + 1)
        for (index, word) in shim.words.enumerated() {
            var le = word.littleEndian
            let replacement = withUnsafeBytes(of: &le) { Data($0) }
            records.append(PatchRecord(
                id: "kernel.hybrid-fairplay-create.shim.\(index)",
                component: "kernelcache",
                offset: caveFileOffset + UInt64(index * 4),
                originalBytes: Data(count: 4),
                replacementBytes: replacement,
                summary: "Install guarded FairPlayIOKit create-handle dispatch shim word \(index)/\(Self.shimWordCount).",
                evidence: [
                    "Create opcode 0xf4272de7756d1401 masked 0x\(Self.maskedCreateOpcode.hex)",
                    "Fallback restores x8/x10/x11/NZCV and replays mov x17,#0x425 -> braa x9,x17",
                    "Cave in com.apple.kernel __TEXT_EXEC,__text (headSlack=\(Self.headSlackWords), tailReserve=\(Self.tailReserveWords))",
                ]
            ))
        }
        records.append(PatchRecord(
            id: "kernel.hybrid-fairplay-create.site",
            component: "kernelcache",
            offset: site.fileOffset,
            original: Self.siteOriginalWord,
            replacement: branchWord,
            summary: "Route only the 24B156 create-handle SendFPMessage opcode to the guarded 22H390 clock handler.",
            evidence: [
                "Unique instruction window before mov x17,#0x425; braa x9,x17 at \(siteVA.hex)",
                "Workspace opcode word checked at [x25,#0x30]; handler entry requires only x25=0x42a",
                "All other opcodes restore NZCV and x8/x10/x11 and rejoin the untouched braa",
            ]
        ))
        return records
    }

    private struct Site {
        let fileOffset: UInt64
    }

    private func locateSite(
        in image: BinaryImage,
        layout: MachOLayout,
        ranges: [Range<UInt64>]
    ) throws -> Site {
        let hits = try locateAll(words: Self.sitePrefixWords, ranges: ranges, image: image)
        guard hits.count == 1, let offset = hits.first else {
            if hits.isEmpty {
                throw PatchfinderError.noCandidate("FairPlayIOKit create-handle dispatch branch")
            }
            throw PatchfinderError.ambiguousCandidate(
                "FairPlayIOKit create-handle dispatch branch",
                offsets: hits
            )
        }
        let siteOffset = offset + UInt64(Self.sitePrefixWords.count * 4)
        let branchWord = try image.readUInt32(at: siteOffset + 4)
        guard branchWord == Self.siteBranchWord else {
            throw PatchfinderError.invalidFixture(
                "unexpected instruction after FairPlayIOKit create branch: \(branchWord.hex)"
            )
        }
        guard let siteVA = layout.virtualAddress(forFileOffset: siteOffset) else {
            throw PatchfinderError.noCandidate("missing VA for FairPlayIOKit create branch")
        }
        let siteWord = try image.readUInt32(at: siteOffset)
        if siteWord != Self.siteOriginalWord,
           ARM64.directBranchTarget(instruction: siteWord, at: siteVA) == nil {
            throw PatchfinderError.invalidFixture(
                "unexpected FairPlayIOKit create branch word: \(siteWord.hex)"
            )
        }
        return Site(fileOffset: siteOffset)
    }

    private func locateUnique(
        words: [UInt32],
        ranges: [Range<UInt64>],
        image: BinaryImage,
        label: String
    ) throws -> UInt64 {
        let hits = try locateAll(words: words, ranges: ranges, image: image)
        guard hits.count == 1, let hit = hits.first else {
            if hits.isEmpty {
                throw PatchfinderError.noCandidate(label)
            }
            throw PatchfinderError.ambiguousCandidate(label, offsets: hits)
        }
        return hit
    }

    private func locateAll(
        words: [UInt32],
        ranges: [Range<UInt64>],
        image: BinaryImage
    ) throws -> [UInt64] {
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
        return hits
    }
}

// MARK: - Shim and cave helpers

private enum FairPlayCreateSupport {
    struct BuiltShim {
        let words: [UInt32]
    }

    static func buildShim(caveVA: UInt64, handlerVA: UInt64, braaVA: UInt64) throws -> BuiltShim {
        var words: [UInt32] = [
            0xD100_83FF, // sub sp, sp, #0x20
            0xD53B_4208, // mrs x8, nzcv
            0xA900_2BE8, // stp x8, x10, [sp]
            0xF900_0BEB, // str x11, [sp, #0x10]
            0xF940_1B2A, // ldr x10, [x25, #0x30]
            0xD292_67AB, // movz x11, #0x933d
            0xF2A4_8F2B, // movk x11, #0x2479, lsl #16
            0xF2D9_6D4B, // movk x11, #0xcb6a, lsl #32
            0xF2F3_A82B, // movk x11, #0x9d41, lsl #48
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
        words[13] = try encodeBranchVA(
            from: caveVA + 13 * 4,
            to: handlerVA,
            label: "FairPlay create shim -> handler"
        )
        words[20] = try encodeBranchVA(
            from: caveVA + 20 * 4,
            to: braaVA,
            label: "FairPlay create shim -> original braa"
        )
        guard UInt64(words.count) == KernelHybridFairPlayCreateResolver.codeWordCount else {
            throw PatchfinderError.invalidFixture("FairPlay shim word count mismatch")
        }
        return BuiltShim(words: words)
    }

    static func resolvePaddingCave(
        siteVA: UInt64,
        handlerVA: UInt64,
        braaVA: UInt64,
        in image: BinaryImage,
        layout: MachOLayout,
        ranges: [Range<UInt64>]
    ) throws -> UInt64 {
        let minimumWords = KernelHybridFairPlayCreateResolver.headSlackWords
            + KernelHybridFairPlayCreateResolver.codeWordCount
            + KernelHybridFairPlayCreateResolver.tailReserveWords
        var candidates: [(offset: UInt64, words: UInt64)] = []

        for range in ranges {
            var cursor = (range.lowerBound + 3) & ~UInt64(3)
            while cursor + 4 <= range.upperBound {
                if try image.readUInt32(at: cursor) == 0 {
                    let start = cursor
                    var words: UInt64 = 0
                    while cursor + 4 <= range.upperBound,
                          try image.readUInt32(at: cursor) == 0 {
                        words += 1
                        cursor += 4
                    }
                    if words >= minimumWords, start > range.lowerBound {
                        candidates.append((start, words))
                    }
                } else {
                    cursor += 4
                }
            }
        }
        candidates.sort {
            $0.words == $1.words ? $0.offset < $1.offset : $0.words > $1.words
        }

        for candidate in candidates {
            let caveOffset = candidate.offset
                + KernelHybridFairPlayCreateResolver.headSlackWords * 4
            guard let caveVA = layout.virtualAddress(forFileOffset: caveOffset) else { continue }
            let caveEnd = caveOffset + KernelHybridFairPlayCreateResolver.codeWordCount * 4
            guard caveEnd <= candidate.offset + candidate.words * 4,
                  caveEnd <= UInt64(image.count)
            else { continue }
            let reachableSite = (try? encodeBranchVA(
                from: siteVA,
                to: caveVA,
                label: "site-to-cave"
            )) != nil
            let reachableHandler = (try? encodeBranchVA(
                from: caveVA + 13 * 4,
                to: handlerVA,
                label: "cave-to-handler"
            )) != nil
            let reachableBraa = (try? encodeBranchVA(
                from: caveVA + 20 * 4,
                to: braaVA,
                label: "cave-to-braa"
            )) != nil
            if reachableSite, reachableHandler, reachableBraa {
                return caveVA
            }
        }
        throw PatchfinderError.noCandidate("reachable main-kernel zero cave for hybrid FairPlay create shim")
    }

    static func encodeBranchVA(from: UInt64, to: UInt64, label: String) throws -> UInt32 {
        guard let word = ARM64.encodeDirectBranch(
            link: false,
            instructionOffset: from,
            target: to
        ) else {
            throw PatchfinderError.noCandidate(
                "branch out of range for \(label): \(from.hex) -> \(to.hex)"
            )
        }
        return word
    }

    static func filesetExecutableTextRanges(
        bundleID: String,
        in image: BinaryImage
    ) throws -> [Range<UInt64>] {
        let entryOff = try findFilesetEntryOffset(bundleID: bundleID, in: image)
        let commandCount = try image.readUInt32(at: entryOff + 16)
        var commandOffset = entryOff + 32
        var ranges: [Range<UInt64>] = []
        for _ in 0..<commandCount {
            guard commandOffset + 8 <= UInt64(image.count) else { break }
            let cmd = try image.readUInt32(at: commandOffset)
            let cmdSize = UInt64(try image.readUInt32(at: commandOffset + 4))
            guard cmdSize >= 8, commandOffset + cmdSize <= UInt64(image.count) else { break }
            if cmd == 0x19, cmdSize >= 72 {
                let segName = try readFixedString(at: commandOffset + 8, maxLen: 16, in: image)
                if segName == "__TEXT_EXEC" {
                    let sectionCount = try image.readUInt32(at: commandOffset + 64)
                    var sectionOffset = commandOffset + 72
                    for _ in 0..<sectionCount {
                        guard sectionOffset + 80 <= commandOffset + cmdSize else { break }
                        let sectionName = try readFixedString(at: sectionOffset, maxLen: 16, in: image)
                        let size = try image.readUInt64(at: sectionOffset + 40)
                        let fileOffset = UInt64(try image.readUInt32(at: sectionOffset + 48))
                        if sectionName == "__text", size > 0,
                           fileOffset + size <= UInt64(image.count) {
                            ranges.append(fileOffset..<(fileOffset + size))
                        }
                        sectionOffset += 80
                    }
                }
            }
            commandOffset += cmdSize
        }
        guard !ranges.isEmpty else {
            throw PatchfinderError.noCandidate("missing __TEXT_EXEC,__text in \(bundleID)")
        }
        return ranges
    }

    static func normalKernelExecutableRanges(
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> [Range<UInt64>] {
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
                    let raw = try image.bytes(
                        at: commandOffset + nameOffset,
                        count: Int(cmdSize - nameOffset)
                    )
                    let name = String(decoding: raw.prefix { $0 != 0 }, as: UTF8.self)
                    if name == "com.apple.kernel" {
                        kernelOffset = fileOffset
                        break
                    }
                }
            }
            commandOffset += cmdSize
        }
        guard let kernelHeader = kernelOffset else {
            return layout.executableFileRanges
        }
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
                let initialProtection = try image.readUInt32(at: innerOffset + 60)
                if segName == "__TEXT_EXEC", (initialProtection & 0x4) != 0, fileSize > 0 {
                    ranges.append(fileOffset..<(fileOffset + fileSize))
                }
            }
            innerOffset += cmdSize
        }
        return ranges.isEmpty ? layout.executableFileRanges : ranges
    }

    private static func findFilesetEntryOffset(
        bundleID: String,
        in image: BinaryImage
    ) throws -> UInt64 {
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
                    let raw = try image.bytes(
                        at: commandOffset + nameOffset,
                        count: Int(cmdSize - nameOffset)
                    )
                    let name = String(decoding: raw.prefix { $0 != 0 }, as: UTF8.self)
                    if name == bundleID { hits.append(fileOffset) }
                }
            }
            commandOffset += cmdSize
        }
        guard hits.count == 1, let hit = hits.first else {
            if hits.isEmpty {
                throw PatchfinderError.noCandidate("LC_FILESET_ENTRY \(bundleID)")
            }
            throw PatchfinderError.ambiguousCandidate("LC_FILESET_ENTRY \(bundleID)", offsets: hits)
        }
        return hit
    }

    private static func readFixedString(
        at offset: UInt64,
        maxLen: Int,
        in image: BinaryImage
    ) throws -> String {
        let bytes = try image.bytes(at: offset, count: maxLen)
        return String(decoding: bytes.prefix { $0 != 0 }, as: UTF8.self)
    }
}
