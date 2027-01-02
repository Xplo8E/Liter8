import Foundation

/// Semantically bridges iOS 27 (`24B156`) `IOMobileFramebuffer::_kern_SwapEnd`
/// (`0x6e0`-byte input struct) to `22H390` `IOMobileFramebufferUserClient::s_swap_end`
/// (`0x514`-byte input struct) at the kernel dispatch boundary.
///
/// ## Why this must live in the kernel for `boot-hybrid-sep`
/// In `24B156` `dyld_shared_cache`, `IOMobileFramebuffer::_kern_SwapEnd` invokes
/// `IOKit::IOConnectCallStructMethod` via a direct intra-cache `BL`, bypassing
/// userland `DYLD_INTERPOSE` shims (`l8hybrid27.dylib`) in `backboardd` and
/// causing `display 1 swap_end returned error e00002c2` (`kIOReturnBadArgument`)
/// at 60 Hz.
///
/// ## Verified `22H390` vs `24B156` ABI Delta (`docs/research/IOS27_A12_IOMFB_AGX_ABI.md`)
/// - `22H390` `IOExternalMethodDispatch` `sel[5]` (`checkStructureInputSize = 0x514`)
///   dispatches to `IOMobileFramebufferUserClient::s_swap_end`, which checks the
///   entitlement flag at `[input + 0x3f0]` (`"com.apple.private.gain-map-access"`)
///   and tail-calls `swap_end(target, input, args->structureInputSize)` (`cmp w2, #0x514`).
/// - Struct bytes `[0x000..0x351]` are offset-identical across `22H390` and `24B156`.
/// - The gain-map flag moved `+0x3f0` (`22H390`) → `+0x3f2` (`24B156`).
/// - The 4-byte per-layer flag array moved `+0x50c..+0x50f` → `+0x52e..+0x531`.
/// - Changing `sel[5].checkStructureInputSize` to `kIOUCVariableStructureSize`
///   (`0xFFFFFFFF`) and inserting a 19-instruction in-place translator at
///   `s_swap_end + 4` preserves stock `0x514` callers verbatim while translating
///   `0x6e0` buffers cleanly in place before `s_swap_end` executes.
public struct KernelHybridIOMFBResolver: Sendable {
    public static let name = "kernel-hybrid-iomfb"

    private static let gainMapEntitlement = "com.apple.private.gain-map-access"
    private static let structSizeIOS18: UInt32 = 0x514
    private static let structSizeIOS27: UInt32 = 0x6E0
    private static let variableStructureSize: UInt32 = 0xFFFF_FFFF
    private static let shimWordCount: UInt64 = 19
    /// Distinct head slack (`256` words = `0x400` bytes) so the cave stays
    /// strictly disjoint from `KernelHybridSysctlResolver` (`headSlackWords = 64`)
    /// and tail-allocated caves (`KernelExecSetuidResolver`).
    private static let headSlackWords: UInt64 = 256
    private static let tailReserveWords: UInt64 = 128

    private static let pacibsp: UInt32 = 0xD503_237F
    private static let expectedPrologueStp: UInt32 = 0xA9BD_57F6 // stp x22, x21, [sp, #-0x30]!
    private static let ldrX19InputStruct: UInt32 = 0xF940_1853   // ldr x19, [x2, #0x30]
    private static let ldrbW8Flag3F0: UInt32 = 0x394F_C268       // ldrb w8, [x19, #0x3f0]
    private static let cmpW8One: UInt32 = 0x7100_051F            // cmp w8, #1
    private static let ldrW2InputSize: UInt32 = 0xB940_3AA2      // ldr w2, [x21, #0x38]

    public init() {}

    public func resolve(in image: BinaryImage) throws -> [PatchRecord] {
        let layout = try MachOLayout(image: image)
        let site = try locateSwapEndSite(in: image, layout: layout)

        let cave: UInt64
        if let existingCave = site.existingCave {
            cave = existingCave
            let expectedShim = try buildShim(site: site, cave: cave, layout: layout)
            for (index, expectedWord) in expectedShim.enumerated() {
                let actual = try image.readUInt32(at: cave + UInt64(index * 4))
                guard actual == expectedWord else {
                    throw PatchfinderError.noCandidate(
                        "IOMFB hybrid swap_end already-applied shim mismatch at word \(index)"
                    )
                }
            }
        } else {
            cave = try resolvePaddingCave(
                branchSiteOffset: site.prologueBranchOffset,
                returnOffset: site.prologueBranchOffset + 4,
                in: image,
                layout: layout
            )
        }

        let shimWords = try buildShim(site: site, cave: cave, layout: layout)
        let branchToCave = try Self.encodeBranch(
            from: site.prologueBranchOffset,
            to: cave,
            layout: layout,
            description: "IOMFB s_swap_end branch to hybrid 0x6e0->0x514 shim"
        )

        var records: [PatchRecord] = []
        records.reserveCapacity(Int(Self.shimWordCount) + 2)

        records.append(PatchRecord(
            id: "kernel.hybrid-iomfb.swap-end-dispatch-size",
            component: "kernelcache",
            offset: site.dispatchStructSizeOffset,
            original: Self.structSizeIOS18,
            replacement: Self.variableStructureSize,
            summary: "Allow variable structureInputSize in IOMFB sel[5] dispatch for iOS 27 0x6e0 SwapEnd",
            evidence: [
                "IOExternalMethodDispatch @ \(site.dispatchEntryOffset.hex) -> s_swap_end @ \(site.handlerOffset.hex)",
                "checkStructureInputSize: \(Self.structSizeIOS18.hex) -> \(Self.variableStructureSize.hex)",
            ]
        ))

        for (index, word) in shimWords.enumerated() {
            records.append(PatchRecord(
                id: "kernel.hybrid-iomfb.swap-end-shim.\(index)",
                component: "kernelcache",
                offset: cave + UInt64(index * 4),
                original: 0,
                replacement: word,
                summary: "Translate iOS 27 0x6e0 IOMFB SwapEnd struct in place to 22H390 0x514 layout",
                evidence: [
                    "com.apple.kernel __TEXT_EXEC cave @ \(cave.hex)",
                    "shim word \(index)/\(Self.shimWordCount)",
                ]
            ))
        }

        records.append(PatchRecord(
            id: "kernel.hybrid-iomfb.swap-end-entry",
            component: "kernelcache",
            offset: site.prologueBranchOffset,
            original: Self.expectedPrologueStp,
            replacement: branchToCave,
            summary: "Redirect IOMFB s_swap_end prologue to hybrid 0x6e0->0x514 translator shim",
            evidence: [
                "s_swap_end @ \(site.handlerOffset.hex) verified with \"\(Self.gainMapEntitlement)\"",
                "branch @ \(site.prologueBranchOffset.hex) -> cave @ \(cave.hex)",
            ]
        ))

        return records
    }

    // MARK: - Semantic Discovery

    private struct SwapEndSite {
        let dispatchEntryOffset: UInt64
        let dispatchStructSizeOffset: UInt64
        let handlerOffset: UInt64
        let prologueBranchOffset: UInt64
        let existingCave: UInt64?
    }

    private func locateSwapEndSite(
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> SwapEndSite {
        let entitlementOffsets = image.findAll(Data(Self.gainMapEntitlement.utf8) + Data([0]))
        guard !entitlementOffsets.isEmpty else {
            throw PatchfinderError.missingAnchor(Self.gainMapEntitlement)
        }
        let entitlementVMs = Set(entitlementOffsets.compactMap { layout.virtualAddress(forFileOffset: $0) })
        guard !entitlementVMs.isEmpty else {
            throw PatchfinderError.missingAnchor("\(Self.gainMapEntitlement) VM address")
        }

        var matches: [SwapEndSite] = []
        let limit = image.count >= 24 ? UInt64(image.count - 24) : 0
        var offset: UInt64 = 0
        while offset <= limit {
            let scalarIn = try image.readUInt32(at: offset + 8)
            let structIn = try image.readUInt32(at: offset + 12)
            let scalarOut = try image.readUInt32(at: offset + 16)
            let structOut = try image.readUInt32(at: offset + 20)

            if scalarIn == 0,
               scalarOut == 0,
               structOut == 0,
               (structIn == Self.structSizeIOS18 || structIn == Self.variableStructureSize) {
                let rawFn = try image.readUInt64(at: offset)
                if let handlerOffset = decodeHandlerOffset(rawFn, image: image, layout: layout),
                   let match = try verifySwapEndHandler(
                       dispatchEntryOffset: offset,
                       handlerOffset: handlerOffset,
                       structIn: structIn,
                       entitlementVMs: entitlementVMs,
                       in: image,
                       layout: layout
                   ) {
                    matches.append(match)
                }
            }
            offset += 8
        }

        guard matches.count == 1, let only = matches.first else {
            if matches.isEmpty {
                throw PatchfinderError.noCandidate("IOMobileFramebufferUserClient::s_swap_end dispatch entry")
            }
            throw PatchfinderError.ambiguousCandidate(
                "IOMobileFramebufferUserClient::s_swap_end dispatch entry",
                offsets: matches.map(\.dispatchEntryOffset)
            )
        }
        return only
    }

    private func decodeHandlerOffset(
        _ rawFn: UInt64,
        image: BinaryImage,
        layout: MachOLayout
    ) -> UInt64? {
        guard rawFn != 0 else { return nil }
        // Support both arm64e chained-fixup pointers (top bit set, low 30 bits = offset)
        // and plain kernel virtual addresses (synthetic tests / unchained images).
        let imageSize = UInt64(image.count)
        if (rawFn & (1 << 63)) != 0 {
            let target = rawFn & 0x3FFF_FFFF
            if target % 4 == 0, target + 0x60 <= imageSize,
               layout.executableFileRanges.contains(where: { $0.contains(target) }) {
                return target
            }
        }
        if let fo = layout.fileOffset(forVirtualAddress: rawFn),
           fo % 4 == 0, fo + 0x60 <= imageSize,
           layout.executableFileRanges.contains(where: { $0.contains(fo) }) {
            return fo
        }
        return nil
    }

    private func verifySwapEndHandler(
        dispatchEntryOffset: UInt64,
        handlerOffset: UInt64,
        structIn: UInt32,
        entitlementVMs: Set<UInt64>,
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> SwapEndSite? {
        guard try image.readUInt32(at: handlerOffset) == Self.pacibsp else {
            return nil
        }

        let branchOffset = handlerOffset + 4
        let w1 = try image.readUInt32(at: branchOffset)
        var existingCave: UInt64?
        if w1 == Self.expectedPrologueStp {
            guard structIn == Self.structSizeIOS18 else { return nil }
        } else if let target = Self.decodeUnconditionalBranchTarget(
            word: w1,
            at: branchOffset,
            layout: layout
        ) {
            guard structIn == Self.variableStructureSize else { return nil }
            existingCave = target
        } else {
            return nil
        }

        var sawInputStructLoad = false
        var sawFlag3F0Load = false
        var sawFlagCmpOne = false
        var sawInputSizeLoad = false
        var sawGainMapRef = false

        let scanEnd = min(UInt64(image.count), handlerOffset + 0x70)
        var cursor = handlerOffset + 8
        while cursor + 4 <= scanEnd {
            let word = try image.readUInt32(at: cursor)
            if word == Self.ldrX19InputStruct { sawInputStructLoad = true }
            if word == Self.ldrbW8Flag3F0 { sawFlag3F0Load = true }
            if word == Self.cmpW8One { sawFlagCmpOne = true }
            if word == Self.ldrW2InputSize { sawInputSizeLoad = true }

            if !sawGainMapRef,
               cursor + 8 <= scanEnd,
               let pcVM = layout.virtualAddress(forFileOffset: cursor),
               let page = Self.decodeADRP(word: word, pc: pcVM),
               let addImm = Self.decodeADDImm(word: try image.readUInt32(at: cursor + 4)) {
                let rdADRP = word & 0x1F
                if addImm.rn == rdADRP, entitlementVMs.contains(page &+ addImm.imm) {
                    sawGainMapRef = true
                }
            }
            cursor += 4
        }

        guard sawInputStructLoad,
              sawFlag3F0Load,
              sawFlagCmpOne,
              sawInputSizeLoad,
              sawGainMapRef
        else {
            return nil
        }

        return SwapEndSite(
            dispatchEntryOffset: dispatchEntryOffset,
            dispatchStructSizeOffset: dispatchEntryOffset + 12,
            handlerOffset: handlerOffset,
            prologueBranchOffset: branchOffset,
            existingCave: existingCave
        )
    }

    // MARK: - Shim Assembly & Cave Allocation

    private func buildShim(
        site: SwapEndSite,
        cave: UInt64,
        layout: MachOLayout
    ) throws -> [UInt32] {
        let returnBranch = try Self.encodeBranch(
            from: cave + 18 * 4,
            to: site.prologueBranchOffset + 4,
            layout: layout,
            description: "IOMFB hybrid shim return branch to s_swap_end + 8"
        )

        let words: [UInt32] = [
            0xF940_1848, // [ 0] ldr   x8, [x2, #0x30]        ; args->structureInput
            0xB400_0208, // [ 1] cbz   x8, +16 (-> [17])      ; null buffer -> stock
            0xB940_3849, // [ 2] ldr   w9, [x2, #0x38]        ; args->structureInputSize
            0x711B_813F, // [ 3] cmp   w9, #0x6e0             ; iOS 27 SwapEnd size?
            0x5400_01A1, // [ 4] b.ne  +13 (-> [17])          ; stock 0x514 or other -> pass through
            0x394F_C90A, // [ 5] ldrb  w10, [x8, #0x3f2]      ; save iOS 27 gain-map flag
            0x9114_B90C, // [ 6] add   x12, x8, #0x52e        ; &src[0x52e] (4-byte layer flags)
            0xB940_018B, // [ 7] ldr   w11, [x12]             ; save 4-byte layer flags
            0x910D_490C, // [ 8] add   x12, x8, #0x352        ; zero start (prefix [0..0x351] identical)
            0x9114_510D, // [ 9] add   x13, x8, #0x514        ; zero end
            0x3800_159F, // [10] strb  wzr, [x12], #1         ; zero [0x352..0x513]
            0xEB0D_019F, // [11] cmp   x12, x13
            0x54FF_FFC3, // [12] b.lo  -2 (-> [10])
            0x390F_C10A, // [13] strb  w10, [x8, #0x3f0]      ; restore gain-map flag at 22H390 +0x3f0
            0xB905_0D0B, // [14] str   w11, [x8, #0x50c]      ; restore layer flags at 22H390 +0x50c
            0x5280_A289, // [15] mov   w9, #0x514             ; 22H390 SwapEnd struct size
            0xB900_3849, // [16] str   w9, [x2, #0x38]        ; rewrite args->structureInputSize
            Self.expectedPrologueStp, // [17] stp x22, x21, [sp, #-0x30]! (displaced prologue)
            returnBranch,             // [18] b s_swap_end + 8
        ]
        precondition(UInt64(words.count) == Self.shimWordCount)
        return words
    }

    private func resolvePaddingCave(
        branchSiteOffset: UInt64,
        returnOffset: UInt64,
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> UInt64 {
        let searchRanges = try normalKernelExecutableRanges(in: image, layout: layout)
        let minWords = Self.headSlackWords + Self.shimWordCount + Self.tailReserveWords
        var candidates: [(offset: UInt64, words: UInt64)] = []

        for range in searchRanges {
            var cursor = (range.lowerBound + 3) & ~UInt64(3)
            while cursor + 4 <= range.upperBound {
                if try image.readUInt32(at: cursor) == 0 {
                    let runStart = cursor
                    var words: UInt64 = 0
                    while cursor + 4 <= range.upperBound,
                          try image.readUInt32(at: cursor) == 0 {
                        words += 1
                        cursor += 4
                    }
                    if words >= minWords {
                        candidates.append((offset: runStart, words: words))
                    }
                } else {
                    cursor += 4
                }
            }
        }

        candidates.sort { $0.words == $1.words ? $0.offset < $1.offset : $0.words > $1.words }

        for candidate in candidates {
            let cave = candidate.offset + Self.headSlackWords * 4
            let canEnter = (try? Self.encodeBranch(
                from: branchSiteOffset,
                to: cave,
                layout: layout,
                description: "branch-to-cave"
            )) != nil
            let canReturn = (try? Self.encodeBranch(
                from: cave + 18 * 4,
                to: returnOffset,
                layout: layout,
                description: "cave-to-return"
            )) != nil
            if canEnter && canReturn {
                return cave
            }
        }

        throw PatchfinderError.noCandidate("reachable padding cave for hybrid IOMFB SwapEnd shim")
    }

    private func normalKernelExecutableRanges(
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> [Range<UInt64>] {
        let commandCount = try image.readUInt32(at: 16)
        var commandOffset: UInt64 = 32
        var filesetKernelOffset: UInt64?

        for _ in 0..<commandCount {
            let cmd = try image.readUInt32(at: commandOffset)
            let cmdSize = UInt64(try image.readUInt32(at: commandOffset + 4))
            guard cmdSize >= 8 else { break }
            if cmd == 0x8000_0035 { // LC_FILESET_ENTRY
                let fileOffset = try image.readUInt64(at: commandOffset + 16)
                let nameOffset = UInt64(try image.readUInt32(at: commandOffset + 24))
                if nameOffset < cmdSize {
                    let raw = try image.bytes(at: commandOffset + nameOffset, count: Int(cmdSize - nameOffset))
                    let entryName = String(decoding: raw.prefix { $0 != 0 }, as: UTF8.self)
                    if entryName == "com.apple.kernel" {
                        filesetKernelOffset = fileOffset
                        break
                    }
                }
            }
            commandOffset += cmdSize
        }

        guard let kernelHeader = filesetKernelOffset else {
            return layout.executableFileRanges
        }

        let innerCommands = try image.readUInt32(at: kernelHeader + 16)
        var innerOffset = kernelHeader + 32
        var ranges: [Range<UInt64>] = []
        for _ in 0..<innerCommands {
            let cmd = try image.readUInt32(at: innerOffset)
            let cmdSize = UInt64(try image.readUInt32(at: innerOffset + 4))
            guard cmdSize >= 8 else { break }
            if cmd == 0x19 { // LC_SEGMENT_64
                let rawName = try image.bytes(at: innerOffset + 8, count: 16)
                let segName = String(decoding: rawName.prefix { $0 != 0 }, as: UTF8.self)
                let fileOff = try image.readUInt64(at: innerOffset + 40)
                let fileSize = try image.readUInt64(at: innerOffset + 48)
                if segName == "__TEXT_EXEC", fileSize > 0, fileOff + fileSize <= image.count {
                    ranges.append(fileOff..<(fileOff + fileSize))
                }
            }
            innerOffset += cmdSize
        }
        return ranges.isEmpty ? layout.executableFileRanges : ranges
    }

    // MARK: - ARM64 Helpers

    private static func encodeBranch(
        from sourceOffset: UInt64,
        to targetOffset: UInt64,
        layout: MachOLayout,
        description: String
    ) throws -> UInt32 {
        guard let srcVM = layout.virtualAddress(forFileOffset: sourceOffset),
              let dstVM = layout.virtualAddress(forFileOffset: targetOffset)
        else {
            throw PatchfinderError.invalidFixture("\(description): unmapped offset")
        }
        let delta = Int64(bitPattern: dstVM &- srcVM)
        guard delta % 4 == 0 else {
            throw PatchfinderError.invalidFixture("\(description): unaligned branch delta")
        }
        let imm26 = delta >> 2
        guard imm26 >= -(1 << 25), imm26 < (1 << 25) else {
            throw PatchfinderError.invalidFixture("\(description): branch target out of ±128 MiB range")
        }
        return 0x1400_0000 | UInt32(bitPattern: Int32(imm26 & 0x03FF_FFFF))
    }

    private static func decodeUnconditionalBranchTarget(
        word: UInt32,
        at offset: UInt64,
        layout: MachOLayout
    ) -> UInt64? {
        guard (word & 0xFC00_0000) == 0x1400_0000,
              let srcVM = layout.virtualAddress(forFileOffset: offset)
        else {
            return nil
        }
        var imm = Int64(word & 0x03FF_FFFF)
        if (imm & (1 << 25)) != 0 {
            imm -= (1 << 26)
        }
        let targetVM = UInt64(bitPattern: Int64(bitPattern: srcVM) &+ (imm << 2))
        return layout.fileOffset(forVirtualAddress: targetVM)
    }

    private static func decodeADRP(word: UInt32, pc: UInt64) -> UInt64? {
        guard (word & 0x9F00_0000) == 0x9000_0000 else { return nil }
        let immlo = Int64((word >> 29) & 0x3)
        let immhi = Int64((word >> 5) & 0x7_FFFF)
        var imm = (immhi << 2) | immlo
        if (imm & (1 << 20)) != 0 {
            imm -= (1 << 21)
        }
        let pageBase = Int64(bitPattern: pc & ~UInt64(0xFFF))
        return UInt64(bitPattern: pageBase &+ (imm << 12))
    }

    private static func decodeADDImm(word: UInt32) -> (rn: UInt32, imm: UInt64)? {
        guard (word & 0xFF80_0000) == 0x9100_0000 else { return nil }
        let shift = (word >> 22) & 0x1
        let imm12 = UInt64((word >> 10) & 0xFFF)
        let rn = (word >> 5) & 0x1F
        return (rn: rn, imm: shift == 1 ? (imm12 << 12) : imm12)
    }
}
