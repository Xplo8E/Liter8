import Foundation

/// Semantically adds a `"temporary-sandbox"` fallback when `22H390`
/// `Sandbox.kext` looks up a builtin Seatbelt profile name that exists only in
/// iOS 27 (`24B156`) userland (for example, `fileprovider-resolver-service`
/// required by `com.apple.FileProviderResolver.Service`).
///
/// ## Root cause (`22H390` `Sandbox.kext` vs `24B156` userland)
/// In `22H390`, `Sandbox.kext`'s builtin-profile exec assignment path invokes
/// `sb_lookup_builtin_profile(req->profile_name)` (`22H390` `fileoff 0x2f8e144`
/// -> `0x2f9ab64`). When a `24B156` binary carries
/// `com.apple.private.sandbox.profile:embedded = fileprovider-resolver-service`
/// (compiled into `24B156` `kc24.bin`, absent from `22H390`), lookup returns
/// `NULL`, branches to `mov w<res>, #22` (`EINVAL`), stores
/// `"failed to assign builtin profile"`, and `hook..execve()` kills the process
/// before `dyld` starts.
///
/// ## Minimal fail-closed compatibility shim
/// 1. Anchors uniquely on `"failed to assign builtin profile"` and its single
///    `ADRP+ADD` xref inside `com.apple.security.sandbox` `__TEXT_EXEC`, then
///    matches the full builtin-profile lookup/instantiate/release stanza
///    immediately preceding it.
/// 2. Anchors uniquely on the NUL-terminated `"temporary-sandbox"` profile
///    name inside the kernel image (mapped non-executable segment with valid
///    VA).
/// 3. Allocates a 9-word (36-byte) trampoline in `com.apple.kernel`
///    `__TEXT_EXEC,__text` zero padding (`headSlackWords = 160`,
///    `tailReserveWords = 3100`, strictly disjoint from
///    `KernelHybridSysctlResolver` `[64, 109)` and `KernelHybridIOMFBResolver`
///    `[256, 275)` and never inside `__PPLTEXT`).
/// 4. Replaces only the single `BL sb_lookup_builtin_profile` call site with
///    `BL <cave>`. The cave keeps **every** `22H390` builtin profile 100%
///    untouched and invokes the fallback lookup for `"temporary-sandbox"`
///    **only** when the primary lookup returns `NULL`. If even
///    `"temporary-sandbox"` cannot be found, the cave returns `NULL` and the
///    caller fails closed with `EINVAL (22)` exactly as stock.
///
/// ### Cave instructions (9 words, 36 bytes, full PACIBSP/RETAB symmetry)
/// ```asm
/// [0] pacibsp                         ; 0xD503_237F
/// [1] stp  x29, x30, [sp, #-0x10]!    ; 0xA9BF_7BFD (16-byte aligned frame)
/// [2] bl   sb_lookup_builtin_profile  ; look up requested x0 verbatim
/// [3] cbnz x0, [7]                    ; hit in 22H390 -> return untouched
/// [4] adrp x0, "temporary-sandbox"@PG
/// [5] add  x0, x0, "temporary-sandbox"@PGOFF
/// [6] bl   sb_lookup_builtin_profile  ; retry once; NULL fails closed
/// [7] ldp  x29, x30, [sp], #0x10      ; 0xA8C1_7BFD (restores entry sp & signed lr)
/// [8] retab                           ; 0xD65F_0FFF
/// ```
public struct KernelHybridSandboxBuiltinProfileResolver: Sendable {
    public static let name = "kernel-hybrid-sandbox-builtin-profile"

    /// Strictly disjoint from `KernelHybridSysctlResolver` (`head=64, shim=45` -> `[64, 109)`)
    /// and `KernelHybridIOMFBResolver` (`head=256, shim=19` -> `[256, 275)`).
    static let headSlackWords: UInt64 = 160
    static let tailReserveWords: UInt64 = 3100
    static let shimWordCount: UInt64 = 9

    private static let failureAnchor = "failed to assign builtin profile"
    private static let fallbackProfileName = "temporary-sandbox"

    private static let stpX29X30Pre16: UInt32 = 0xA9BF_7BFD // stp x29, x30, [sp, #-0x10]!
    private static let ldpX29X30Post16: UInt32 = 0xA8C1_7BFD // ldp x29, x30, [sp], #0x10
    private static let retab: UInt32 = 0xD65F_0FFF

    public init() {}

    public func resolve(in image: BinaryImage) throws -> [PatchRecord] {
        let layout = try MachOLayout(image: image)
        let site = try locateSite(in: image, layout: layout)
        let fallbackNameOffset = try locateFallbackProfileString(in: image, layout: layout)
        let normalRanges = try normalKernelTextRanges(in: image, layout: layout)

        let cave: UInt64
        let stockLookupOffset: UInt64
        let originalBLWord: UInt32

        if let existingCave = site.existingCave {
            cave = existingCave
            let word2 = try image.readUInt32(at: cave + 2 * 4)
            guard let caveVA2 = layout.virtualAddress(forFileOffset: cave + 2 * 4),
                  let lookupVA = ARM64.branchLinkTarget(instruction: word2, at: caveVA2),
                  let recoveredLookup = layout.fileOffset(forVirtualAddress: lookupVA),
                  site.sandboxExecRange.contains(recoveredLookup)
            else {
                throw PatchfinderError.noCandidate(
                    "Sandbox builtin-profile fallback cave BL recovery failed at \(cave.hex)"
                )
            }
            stockLookupOffset = recoveredLookup
            let expectedShim = try buildShim(
                cave: cave,
                lookupOffset: stockLookupOffset,
                fallbackNameOffset: fallbackNameOffset,
                layout: layout
            )
            for (index, expectedWord) in expectedShim.enumerated() {
                let actual = try image.readUInt32(at: cave + UInt64(index * 4))
                guard actual == expectedWord else {
                    throw PatchfinderError.preimageMismatch(
                        id: "kernel.hybrid-sandbox-builtin-profile.shim.\(index)",
                        offset: cave + UInt64(index * 4),
                        expected: Self.littleEndianData(expectedWord),
                        found: Self.littleEndianData(actual)
                    )
                }
            }
            originalBLWord = try Self.encodeDirectBranch(
                from: site.callSiteOffset,
                to: stockLookupOffset,
                link: true,
                layout: layout,
                description: "stock bl sb_lookup_builtin_profile"
            )
        } else {
            guard let target = site.stockLookupOffset else {
                throw PatchfinderError.noCandidate("stock sb_lookup_builtin_profile target")
            }
            stockLookupOffset = target
            cave = try resolvePaddingCave(
                callSiteOffset: site.callSiteOffset,
                lookupOffset: stockLookupOffset,
                fallbackNameOffset: fallbackNameOffset,
                in: image,
                layout: layout,
                normalRanges: normalRanges
            )
            originalBLWord = site.currentCallWord
        }

        let shimWords = try buildShim(
            cave: cave,
            lookupOffset: stockLookupOffset,
            fallbackNameOffset: fallbackNameOffset,
            layout: layout
        )
        let hookBL = try Self.encodeDirectBranch(
            from: site.callSiteOffset,
            to: cave,
            link: true,
            layout: layout,
            description: "bl sb_lookup_builtin_profile -> fallback cave"
        )

        var records: [PatchRecord] = []
        records.reserveCapacity(Int(Self.shimWordCount) + 1)
        for (index, word) in shimWords.enumerated() {
            records.append(PatchRecord(
                id: "kernel.hybrid-sandbox-builtin-profile.shim.\(index)",
                component: "kernelcache",
                offset: cave + UInt64(index * 4),
                original: UInt32(0),
                replacement: word,
                summary: "Fallback missing Sandbox builtin profile lookup to temporary-sandbox word",
                evidence: [
                    "com.apple.kernel __TEXT_EXEC,__text cave @ \(cave.hex) (headSlack=\(Self.headSlackWords), tailReserve=\(Self.tailReserveWords))",
                    "word \(index)/\(Self.shimWordCount), fallback=\(Self.fallbackProfileName) @ \(fallbackNameOffset.hex)",
                ]
            ))
        }
        records.append(PatchRecord(
            id: "kernel.hybrid-sandbox-builtin-profile.hook",
            component: "kernelcache",
            offset: site.callSiteOffset,
            original: originalBLWord,
            replacement: hookBL,
            summary: "Route Sandbox builtin-profile lookup through temporary-sandbox fallback on NULL",
            evidence: [
                "failure anchor xref @ \(site.failureXrefOffset.hex)",
                "bl @ \(site.callSiteOffset.hex): \(stockLookupOffset.hex) -> cave @ \(cave.hex)",
                "fallback=\(Self.fallbackProfileName) @ \(fallbackNameOffset.hex)",
            ]
        ))
        return records
    }

    // MARK: - Site discovery

    private struct BuiltinProfileSite {
        let failureXrefOffset: UInt64
        let callSiteOffset: UInt64
        let currentCallWord: UInt32
        let stockLookupOffset: UInt64?
        let existingCave: UInt64?
        let sandboxExecRange: Range<UInt64>
    }

    private func locateSite(
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> BuiltinProfileSite {
        let anchorOffsets = image.findAll(utf8: Self.failureAnchor, nulTerminated: true)
        guard let anchorOffset = anchorOffsets.only else {
            if anchorOffsets.isEmpty {
                throw PatchfinderError.missingAnchor(Self.failureAnchor)
            }
            throw PatchfinderError.ambiguousAnchor(Self.failureAnchor, count: anchorOffsets.count)
        }

        let sandboxExec = try filesetExecutableRange(
            named: "com.apple.security.sandbox",
            in: image,
            layout: layout
        )
        let rawRefs = try layout.adrpAddReferences(toFileOffset: anchorOffset)
        let refs = collapseADRPAddReferences(rawRefs).filter { ref in
            if let sandboxExec {
                return sandboxExec.contains(ref.adrpOffset)
            }
            return layout.executableFileRanges.contains { $0.contains(ref.adrpOffset) }
        }
        guard let ref = refs.only else {
            if refs.isEmpty {
                throw PatchfinderError.noCandidate("\(Self.failureAnchor) xref")
            }
            throw PatchfinderError.ambiguousCandidate(
                "\(Self.failureAnchor) xref",
                offsets: refs.map(\.adrpOffset)
            )
        }

        let resolvedExecRange = sandboxExec
            ?? layout.executableFileRanges.first { $0.contains(ref.adrpOffset) }
        guard let execRange = resolvedExecRange else {
            throw PatchfinderError.invalidFixture("\(Self.failureAnchor) xref outside executable range")
        }

        let normalRanges = try normalKernelTextRanges(in: image, layout: layout)

        // Immediately ahead of `ref.adrpOffset` sits `mov w<resReg>, #22` (EINVAL),
        // targeted by `cbz x0, <movEinval>` on missing builtin profile.
        guard ref.adrpOffset >= execRange.lowerBound + 4 + 12 * 4 else {
            throw PatchfinderError.missingAnchor("builtin profile lookup window before \(ref.adrpOffset.hex)")
        }
        let movEinvalOffset = ref.adrpOffset - 4
        let movEinvalWord = try image.readUInt32(at: movEinvalOffset)
        guard let errReg = Self.decodeMovW22(movEinvalWord) else {
            throw PatchfinderError.noCandidate("MOV W<res>, #22 before \(Self.failureAnchor) xref")
        }

        let scanStart = max(execRange.lowerBound, movEinvalOffset - min(movEinvalOffset - execRange.lowerBound, 64 * 4))
        var matches: [BuiltinProfileSite] = []
        var cursor = scanStart
        while cursor + 12 * 4 <= movEinvalOffset {
            let w0 = try image.readUInt32(at: cursor)       // ldr x<auxReg>, [x<reqReg>, #imm]
            let w1 = try image.readUInt32(at: cursor + 4)   // bl sb_lookup_builtin_profile (PATCH SITE)
            let w2 = try image.readUInt32(at: cursor + 8)   // cbz x0, movEinvalOffset
            let w3 = try image.readUInt32(at: cursor + 12)  // mov x<collReg>, x0
            let w4 = try image.readUInt32(at: cursor + 16)  // add x0, sp, #slot
            let w5 = try image.readUInt32(at: cursor + 20)  // mov x1, x<collReg>
            let w6 = try image.readUInt32(at: cursor + 24)  // mov x2, x<auxReg>
            let w7 = try image.readUInt32(at: cursor + 28)  // bl instantiate_builtin_profile
            let w8 = try image.readUInt32(at: cursor + 32)  // mov x<errReg>, x0
            let w9 = try image.readUInt32(at: cursor + 36)  // mov x0, x<collReg>
            let w10 = try image.readUInt32(at: cursor + 40) // bl release
            let w11 = try image.readUInt32(at: cursor + 44) // cbnz w<errReg>, ref.adrpOffset

            let callSite = cursor + 4
            if let auxReg = Self.decodeLDRXCalleeBase(w0),
               auxReg == errReg,
               let callVA = layout.virtualAddress(forFileOffset: callSite),
               let lookupTargetVA = ARM64.branchLinkTarget(instruction: w1, at: callVA),
               let lookupTarget = layout.fileOffset(forVirtualAddress: lookupTargetVA),
               let cbzVA = layout.virtualAddress(forFileOffset: cursor + 8),
               let cbzTargetVA = ARM64.conditionalTarget(instruction: w2, at: cbzVA),
               Self.isCBZX0(w2),
               layout.fileOffset(forVirtualAddress: cbzTargetVA) == movEinvalOffset,
               let collReg = Self.decodeMovCalleeFromX0(w3),
               collReg != auxReg,
               Self.isAddX0SPImmediate(w4),
               w5 == Self.encodeMovX(destination: 1, source: collReg),
               w6 == Self.encodeMovX(destination: 2, source: auxReg),
               let instVA = layout.virtualAddress(forFileOffset: cursor + 28),
               let instTargetVA = ARM64.branchLinkTarget(instruction: w7, at: instVA),
               let instTarget = layout.fileOffset(forVirtualAddress: instTargetVA),
               execRange.contains(instTarget),
               w8 == Self.encodeMovX(destination: errReg, source: 0),
               w9 == Self.encodeMovX(destination: 0, source: collReg),
               let relVA = layout.virtualAddress(forFileOffset: cursor + 40),
               let relTargetVA = ARM64.branchLinkTarget(instruction: w10, at: relVA),
               let relTarget = layout.fileOffset(forVirtualAddress: relTargetVA),
               execRange.contains(relTarget),
               Self.isCBNZW(w11, register: errReg),
               let cbnzVA = layout.virtualAddress(forFileOffset: cursor + 44),
               let cbnzTargetVA = ARM64.conditionalTarget(instruction: w11, at: cbnzVA),
               layout.fileOffset(forVirtualAddress: cbnzTargetVA) == ref.adrpOffset
            {
                if execRange.contains(lookupTarget) {
                    matches.append(BuiltinProfileSite(
                        failureXrefOffset: ref.adrpOffset,
                        callSiteOffset: callSite,
                        currentCallWord: w1,
                        stockLookupOffset: lookupTarget,
                        existingCave: nil,
                        sandboxExecRange: execRange
                    ))
                } else if normalRanges.contains(where: { $0.contains(lookupTarget) }),
                          try isFallbackCavePrologue(at: lookupTarget, in: image)
                {
                    matches.append(BuiltinProfileSite(
                        failureXrefOffset: ref.adrpOffset,
                        callSiteOffset: callSite,
                        currentCallWord: w1,
                        stockLookupOffset: nil,
                        existingCave: lookupTarget,
                        sandboxExecRange: execRange
                    ))
                }
            }
            cursor += 4
        }

        guard let unique = matches.only else {
            if matches.isEmpty {
                throw PatchfinderError.noCandidate("Sandbox builtin-profile lookup stanza")
            }
            throw PatchfinderError.ambiguousCandidate(
                "Sandbox builtin-profile lookup stanza",
                offsets: matches.map(\.callSiteOffset)
            )
        }
        return unique
    }

    private func isFallbackCavePrologue(at cave: UInt64, in image: BinaryImage) throws -> Bool {
        guard cave + Self.shimWordCount * 4 <= UInt64(image.count) else { return false }
        return try image.readUInt32(at: cave) == ARM64.pacibsp
            && image.readUInt32(at: cave + 4) == Self.stpX29X30Pre16
            && image.readUInt32(at: cave + 7 * 4) == Self.ldpX29X30Post16
            && image.readUInt32(at: cave + 8 * 4) == Self.retab
    }

    private func locateFallbackProfileString(
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> UInt64 {
        let offsets = image.findAll(utf8: Self.fallbackProfileName, nulTerminated: true)
        guard let offset = offsets.only else {
            if offsets.isEmpty {
                throw PatchfinderError.missingAnchor(Self.fallbackProfileName)
            }
            throw PatchfinderError.ambiguousAnchor(Self.fallbackProfileName, count: offsets.count)
        }
        guard layout.virtualAddress(forFileOffset: offset) != nil,
              !layout.executableFileRanges.contains(where: { $0.contains(offset) })
        else {
            throw PatchfinderError.invalidFixture(
                "\(Self.fallbackProfileName) string at \(offset.hex) is not in a mapped non-executable segment"
            )
        }
        return offset
    }

    // MARK: - Shim construction & cave allocation

    private func buildShim(
        cave: UInt64,
        lookupOffset: UInt64,
        fallbackNameOffset: UInt64,
        layout: MachOLayout
    ) throws -> [UInt32] {
        guard let fallbackVA = layout.virtualAddress(forFileOffset: fallbackNameOffset),
              let adrpVA = layout.virtualAddress(forFileOffset: cave + 4 * 4),
              let adrpWord = ARM64.encodeADRP(register: 0, instructionOffset: adrpVA, target: fallbackVA),
              let addWord = ARM64.encodeAddImmediate(
                  destination: 0,
                  source: 0,
                  immediate: UInt32(fallbackVA & 0xFFF)
              ),
              let cbnzVA = layout.virtualAddress(forFileOffset: cave + 3 * 4),
              let doneVA = layout.virtualAddress(forFileOffset: cave + 7 * 4),
              let cbnzDone = ARM64.encodeCompareBranch(like: 0xB500_0000, at: cbnzVA, target: doneVA)
        else {
            throw PatchfinderError.invalidFixture("failed to encode temporary-sandbox fallback cave instructions")
        }

        let primaryBL = try Self.encodeDirectBranch(
            from: cave + 2 * 4,
            to: lookupOffset,
            link: true,
            layout: layout,
            description: "cave primary bl sb_lookup_builtin_profile"
        )
        let fallbackBL = try Self.encodeDirectBranch(
            from: cave + 6 * 4,
            to: lookupOffset,
            link: true,
            layout: layout,
            description: "cave fallback bl sb_lookup_builtin_profile"
        )

        let words: [UInt32] = [
            ARM64.pacibsp,        // [0] pacibsp
            Self.stpX29X30Pre16,  // [1] stp x29, x30, [sp, #-0x10]!
            primaryBL,            // [2] bl sb_lookup_builtin_profile
            cbnzDone,             // [3] cbnz x0, [7]
            adrpWord,             // [4] adrp x0, "temporary-sandbox"@PAGE
            addWord,              // [5] add  x0, x0, "temporary-sandbox"@PAGEOFF
            fallbackBL,           // [6] bl sb_lookup_builtin_profile
            Self.ldpX29X30Post16, // [7] ldp x29, x30, [sp], #0x10
            Self.retab,           // [8] retab
        ]
        precondition(UInt64(words.count) == Self.shimWordCount)
        return words
    }

    private func resolvePaddingCave(
        callSiteOffset: UInt64,
        lookupOffset: UInt64,
        fallbackNameOffset: UInt64,
        in image: BinaryImage,
        layout: MachOLayout,
        normalRanges: [Range<UInt64>]
    ) throws -> UInt64 {
        let minWords = Self.headSlackWords + Self.shimWordCount + Self.tailReserveWords
        var candidates: [(offset: UInt64, words: UInt64)] = []

        for range in normalRanges {
            var cursor = (range.lowerBound + 3) & ~UInt64(3)
            while cursor + 4 <= range.upperBound {
                if try image.readUInt32(at: cursor) == 0 {
                    let runStart = cursor
                    var words: UInt64 = 0
                    while cursor + 4 <= range.upperBound,
                          try image.readUInt32(at: cursor) == 0
                    {
                        words += 1
                        cursor += 4
                    }
                    if words >= minWords, runStart > range.lowerBound {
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
            let canEnter = (try? Self.encodeDirectBranch(
                from: callSiteOffset,
                to: cave,
                link: true,
                layout: layout,
                description: "bl-to-cave"
            )) != nil
            let canBuild = (try? buildShim(
                cave: cave,
                lookupOffset: lookupOffset,
                fallbackNameOffset: fallbackNameOffset,
                layout: layout
            )) != nil
            guard canEnter, canBuild else { continue }
            var allZero = true
            for i in 0..<Self.shimWordCount {
                if try image.readUInt32(at: cave + i * 4) != 0 {
                    allZero = false
                    break
                }
            }
            if allZero {
                return cave
            }
        }

        throw PatchfinderError.noCandidate(
            "reachable unclaimed padding cave for Sandbox builtin-profile fallback shim"
        )
    }

    // MARK: - Fileset & section helpers

    private func filesetExecutableRange(
        named targetName: String,
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> Range<UInt64>? {
        guard let headerOffset = try findFilesetHeaderOffset(named: targetName, in: image) else {
            return nil
        }
        let innerCommands = try image.readUInt32(at: headerOffset + 16)
        var innerOffset = headerOffset + 32
        for _ in 0..<innerCommands {
            let cmd = try image.readUInt32(at: innerOffset)
            let cmdSize = UInt64(try image.readUInt32(at: innerOffset + 4))
            guard cmdSize >= 8 else { break }
            if cmd == 0x19 { // LC_SEGMENT_64
                let rawName = try image.bytes(at: innerOffset + 8, count: 16)
                let segName = String(decoding: rawName.prefix { $0 != 0 }, as: UTF8.self)
                let fileOff = try image.readUInt64(at: innerOffset + 40)
                let fileSize = try image.readUInt64(at: innerOffset + 48)
                if segName == "__TEXT_EXEC", fileSize > 0, fileOff + fileSize <= UInt64(image.count) {
                    return fileOff..<(fileOff + fileSize)
                }
            }
            innerOffset += cmdSize
        }
        return nil
    }

    private func normalKernelTextRanges(
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> [Range<UInt64>] {
        guard let kernelHeader = try findFilesetHeaderOffset(named: "com.apple.kernel", in: image) else {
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
                let rawSeg = try image.bytes(at: innerOffset + 8, count: 16)
                let segName = String(decoding: rawSeg.prefix { $0 != 0 }, as: UTF8.self)
                let nsects = try image.readUInt32(at: innerOffset + 64)
                if segName == "__TEXT_EXEC" {
                    var sectOffset = innerOffset + 72
                    for _ in 0..<nsects {
                        let rawSect = try image.bytes(at: sectOffset, count: 16)
                        let sectName = String(decoding: rawSect.prefix { $0 != 0 }, as: UTF8.self)
                        let sectSize = try image.readUInt64(at: sectOffset + 40)
                        let sectFileOff = UInt64(try image.readUInt32(at: sectOffset + 48))
                        if sectName == "__text",
                           sectSize > 0,
                           sectFileOff + sectSize <= UInt64(image.count)
                        {
                            ranges.append(sectFileOff..<(sectFileOff + sectSize))
                        }
                        sectOffset += 80
                    }
                }
            }
            innerOffset += cmdSize
        }
        return ranges
    }

    private func findFilesetHeaderOffset(named targetName: String, in image: BinaryImage) throws -> UInt64? {
        guard image.count >= 32 else { return nil }
        let commandCount = try image.readUInt32(at: 16)
        var commandOffset: UInt64 = 32
        for _ in 0..<commandCount {
            guard commandOffset + 8 <= UInt64(image.count) else { break }
            let cmd = try image.readUInt32(at: commandOffset)
            let cmdSize = UInt64(try image.readUInt32(at: commandOffset + 4))
            guard cmdSize >= 8, commandOffset + cmdSize <= UInt64(image.count) else { break }
            if cmd == 0x8000_0035, cmdSize >= 28 { // LC_FILESET_ENTRY
                let fileOffset = try image.readUInt64(at: commandOffset + 16)
                let nameOffset = UInt64(try image.readUInt32(at: commandOffset + 24))
                if nameOffset < cmdSize {
                    let raw = try image.bytes(at: commandOffset + nameOffset, count: Int(cmdSize - nameOffset))
                    let entryName = String(decoding: raw.prefix { $0 != 0 }, as: UTF8.self)
                    if entryName == targetName, fileOffset + 32 <= UInt64(image.count) {
                        return fileOffset
                    }
                }
            }
            commandOffset += cmdSize
        }
        return nil
    }

    private func collapseADRPAddReferences(_ refs: [ADRPAddReference]) -> [ADRPAddReference] {
        var byAddOffset: [UInt64: ADRPAddReference] = [:]
        for ref in refs {
            if let existing = byAddOffset[ref.addOffset] {
                if ref.adrpOffset > existing.adrpOffset {
                    byAddOffset[ref.addOffset] = ref
                }
            } else {
                byAddOffset[ref.addOffset] = ref
            }
        }
        return byAddOffset.values.sorted { $0.addOffset < $1.addOffset }
    }

    // MARK: - ARM64 instruction decoding/encoding helpers

    /// `MOVZ Wd, #22` (`0x5280_02C0 | Rd`), accepting callee-saved `W19...W28`.
    private static func decodeMovW22(_ word: UInt32) -> Int? {
        guard (word & 0xFFFF_FFE0) == 0x5280_02C0 else { return nil }
        let rd = Int(word & 0x1F)
        return (19...28).contains(rd) ? rd : nil
    }

    /// `LDR Xd, [Xn, #pimm*8]` where both `Xd` and `Xn` are distinct callee-saved `X19...X28`.
    private static func decodeLDRXCalleeBase(_ word: UInt32) -> Int? {
        guard (word & 0xFFC0_0000) == 0xF940_0000 else { return nil }
        let rd = Int(word & 0x1F)
        let rn = Int((word >> 5) & 0x1F)
        guard (19...28).contains(rd), (19...28).contains(rn), rd != rn else { return nil }
        return rd
    }

    /// `MOV Xd, X0` (`ORR Xd, XZR, X0` = `0xAA00_03E0 | Rd`), accepting callee-saved `X19...X28`.
    private static func decodeMovCalleeFromX0(_ word: UInt32) -> Int? {
        guard (word & 0xFFFF_FFE0) == 0xAA00_03E0 else { return nil }
        let rd = Int(word & 0x1F)
        return (19...28).contains(rd) ? rd : nil
    }

    /// `CBZ X0, #imm19` (`sf=1, op=0, 011010, Rt=0`).
    private static func isCBZX0(_ word: UInt32) -> Bool {
        (word & 0xFF00_001F) == 0xB400_0000
    }

    /// `CBNZ Wt, #imm19` (`sf=0, op=1, 011010, Rt=register`).
    private static func isCBNZW(_ word: UInt32, register: Int) -> Bool {
        (word & 0xFF00_001F) == (0x3500_0000 | UInt32(register & 0x1F))
    }

    /// `ADD X0, SP, #imm12` (`sf=1, op=0, S=0, 10001, sh=0, Rn=31, Rd=0`).
    private static func isAddX0SPImmediate(_ word: UInt32) -> Bool {
        (word & 0xFF80_03FF) == 0x9100_03E0
    }

    private static func encodeMovX(destination rd: Int, source rm: Int) -> UInt32 {
        0xAA00_03E0 | (UInt32(rm & 0x1F) << 16) | UInt32(rd & 0x1F)
    }

    private static func encodeDirectBranch(
        from sourceOffset: UInt64,
        to targetOffset: UInt64,
        link: Bool,
        layout: MachOLayout,
        description: String
    ) throws -> UInt32 {
        guard let sourceVA = layout.virtualAddress(forFileOffset: sourceOffset),
              let targetVA = layout.virtualAddress(forFileOffset: targetOffset),
              let encoded = ARM64.encodeDirectBranch(
                  link: link,
                  instructionOffset: sourceVA,
                  target: targetVA
              )
        else {
            throw PatchfinderError.invalidFixture(
                "\(description) branch out of range or unmapped (\(sourceOffset.hex) -> \(targetOffset.hex))"
            )
        }
        return encoded
    }

    private static func littleEndianData(_ word: UInt32) -> Data {
        var le = word.littleEndian
        return withUnsafeBytes(of: &le) { Data($0) }
    }
}

private extension Collection {
    var only: Element? { count == 1 ? first : nil }
}
