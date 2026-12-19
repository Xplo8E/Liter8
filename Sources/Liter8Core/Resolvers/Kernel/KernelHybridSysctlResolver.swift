import Foundation

/// Aliases the iOS 27 sysctl `"security.mac.lockdown_mode_state_public"` to
/// `"security.mac.lockdown_mode_state"` inside XNU's `name2oid()` lookup on
/// `22H390` (`xnu-11417`) when booting an iOS 27 (`24B156`) hybrid userland.
///
/// ### Why a kernel-side `name2oid()` alias is required
///
/// Immediately after early boot completes, `24B156` `launchd` calls
/// `_os_lockdown_mode_enabled()` in `libsystem_darwin.dylib`. On `24B156`,
/// `___os_lockdown_mode_enabled_block_invoke` calls `sysctlbyname` for
/// `"security.mac.lockdown_mode_state_public"` through a direct shared-cache
/// `__TEXT` branch island (bypassing `DYLD_INTERPOSE`) and calls `abort()`
/// (`SIGABRT`) if `sysctlbyname` returns `-1` (`ENOENT`). Because `launchd` is
/// PID 1, `ENOENT` terminates system boot before any LaunchDaemons spawn.
///
/// `22H390` already exports `"security.mac.lockdown_mode_state"` with
/// `CTLFLAG_RD | CTLFLAG_ANYBODY | CTLTYPE_INT` (`sysctl_handle_int`, zero
/// entitlement checks). Because `_os_lockdown_mode_enabled` zero-initializes
/// an 8-byte `uint64_t` buffer (`len = 8`) and compares `val == 1`, writing a
/// 4-byte little-endian `int` (`0` or `1`) via `sysctl_handle_int` produces
/// the exact expected value for both `launchd` and shared-cache frameworks.
///
/// ### Semantic discovery and zero-data-read ARM64e shim
///
/// 1. Verify `"lockdown_mode_state"` exists as a standalone NUL-terminated C
///    string in the kernel image and `"lockdown_mode_state_public"` does not
///    (fail closed on kernels that already provide the iOS 27 sysctl).
/// 2. Locate the unique `struct sysctl_oid` entry whose `oid_name` field
///    points to `"name2oid"`, and resolve its `oid_handler` (`+0x08`) to
///    `sysctl_sysctl_name2oid`.
/// 3. Inside `sysctl_sysctl_name2oid`, find the unique `bl` target matching
///    `name2oid()` (`ldrb wT, [x0]; cbz wT, ...; pacibsp; ...; mov xName, x0;
///    bl <strlen>; add xEnd, xName, x0; ldurb wC, [xEnd, #-1]; cmp wC, #'.'`).
///    Note that `name2oid()` already mutates its writable kernel-allocated
///    `name` buffer in place (`sturb wzr` / `strb wzr`).
/// 4. Allocate a 45-word (180-byte) unclaimed zero-filled cave near the start
///    (`+0x100` guard slack) of the largest zero run in `com.apple.kernel`
///    `__TEXT_EXEC` (never `__PPLTEXT`, and disjoint from tail-allocated caves
///    such as `KernelExecSetuidResolver`).
/// 5. Redirect `bl <strlen>` to the shim, which calls `<strlen>`, exits in a
///    single compare for every `len != 39`, and when `len == 39` compares the
///    five 8-byte little-endian chunks of
///    `"security.mac.lockdown_mode_state_public\0"` against inline `MOVZ/MOVK`
///    immediates (zero reads from `__TEXT_EXEC`, zero extra external calls).
///    On exact match, it truncates `name[32] = '\0'` and returns `32`.
public struct KernelHybridSysctlResolver: Sendable {
    public static let name = "kernel-hybrid-sysctl"

    private static let sourceSysctlName = "security.mac.lockdown_mode_state_public"
    private static let targetSysctlName = "security.mac.lockdown_mode_state"
    private static let sourceLength: UInt32 = 39
    private static let targetLength: UInt32 = 32
    private static let shimWordCount: UInt64 = 45
    /// Guard slack at both ends of a candidate zero run so the shim stays
    /// strictly inside the run and disjoint from tail-allocated shims.
    private static let headSlackWords: UInt64 = 64
    private static let tailReserveWords: UInt64 = 128

    /// Little-endian 64-bit chunks of `"security.mac.lockdown_mode_state_public\0"`
    /// (40 bytes total = 39 characters + terminating NUL).
    private static let sourceChunks: [UInt64] = [
        0x7974_6972_7563_6573, // "security"
        0x636F_6C2E_6361_6D2E, // ".mac.loc"
        0x6F6D_5F6E_776F_646B, // "kdown_mo"
        0x6574_6174_735F_6564, // "de_state"
        0x0063_696C_6275_705F, // "_public\0"
    ]

    public init() {}

    public func resolve(in image: BinaryImage) throws -> [PatchRecord] {
        let layout = try MachOLayout(image: image)
        try verifySysctlPreconditions(in: image)

        let handlerOffset = try locateSysctlName2OIDHandler(in: image, layout: layout)
        let site = try locateName2OIDStrlenSite(
            in: image,
            layout: layout,
            handlerOffset: handlerOffset
        )

        let cave: UInt64
        if let existingCave = site.existingCave {
            cave = existingCave
            let expectedShim = try buildShim(site: site, cave: cave, layout: layout)
            for (index, expectedWord) in expectedShim.enumerated() {
                let actual = try image.readUInt32(at: cave + UInt64(index * 4))
                guard actual == expectedWord else {
                    throw PatchfinderError.noCandidate(
                        "name2oid hybrid sysctl already-applied shim mismatch at word \(index)"
                    )
                }
            }
        } else {
            cave = try resolvePaddingCave(
                blSiteOffset: site.blSiteOffset,
                strlenOffset: site.strlenOffset,
                in: image,
                layout: layout
            )
        }

        let shimWords = try buildShim(site: site, cave: cave, layout: layout)
        let blCave = try Self.encodeBranch(
            from: site.blSiteOffset,
            to: cave,
            link: true,
            layout: layout,
            description: "name2oid bl to hybrid sysctl alias shim"
        )

        var records: [PatchRecord] = []
        records.reserveCapacity(Int(Self.shimWordCount) + 1)

        for (index, word) in shimWords.enumerated() {
            records.append(PatchRecord(
                id: "kernel.hybrid-sysctl.lockdown-mode-alias.shim.\(index)",
                component: "kernelcache",
                offset: cave + UInt64(index * 4),
                original: UInt32(0),
                replacement: word,
                summary: "Alias \(Self.sourceSysctlName) to \(Self.targetSysctlName) in name2oid",
                evidence: [
                    "unclaimed zero-filled executable cave in com.apple.kernel __TEXT_EXEC (head+0x100)",
                    "zero-data-read inline 5x64-bit comparison truncating _public suffix to 32 bytes",
                ]
            ))
        }

        records.append(PatchRecord(
            id: "kernel.hybrid-sysctl.lockdown-mode-alias.hook",
            component: "kernelcache",
            offset: site.blSiteOffset,
            original: site.stockBlWord,
            replacement: blCave,
            summary: "Redirect name2oid strlen call through hybrid sysctl alias shim",
            evidence: [
                "sysctl_sysctl_name2oid @ \(handlerOffset.hex) -> name2oid @ \(site.name2oidOffset.hex)",
                "strlen @ \(site.strlenOffset.hex), nameReg=x\(site.nameReg)",
            ]
        ))

        return records
    }

    // MARK: - Preconditions & Semantic Discovery

    private func verifySysctlPreconditions(in image: BinaryImage) throws {
        let baseHits = standaloneCStringOffsets(for: "lockdown_mode_state", in: image)
        guard !baseHits.isEmpty else {
            throw PatchfinderError.missingAnchor("lockdown_mode_state")
        }

        let publicHits = standaloneCStringOffsets(for: "lockdown_mode_state_public", in: image)
        guard publicHits.isEmpty else {
            throw PatchfinderError.noCandidate(
                "kernel already defines lockdown_mode_state_public (\(publicHits.count) hit(s))"
            )
        }
    }

    private func locateSysctlName2OIDHandler(
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> UInt64 {
        let nameHits = standaloneCStringOffsets(for: "name2oid", in: image)
        guard let nameStringOffset = nameHits.only else {
            if nameHits.isEmpty {
                throw PatchfinderError.missingAnchor("name2oid")
            }
            throw PatchfinderError.ambiguousAnchor("name2oid", count: nameHits.count)
        }

        guard let baseVA = layout.segments.map(\.virtualAddress).min() else {
            throw PatchfinderError.invalidFixture("Mach-O has no segments")
        }

        var handlerCandidates: [UInt64] = []
        for segment in layout.segments where !segment.isExecutable {
            let start = (segment.fileOffset + 7) & ~UInt64(7)
            let end = segment.fileOffset + segment.fileSize
            guard start + 16 <= end else { continue }
            var cursor = start
            while cursor + 16 <= end {
                let rawNamePtr = try image.readUInt64(at: cursor)
                if resolveKernelPointer(rawNamePtr, baseVA: baseVA, layout: layout) == nameStringOffset {
                    let rawHandlerPtr = try image.readUInt64(at: cursor + 8)
                    if let handlerOffset = resolveKernelPointer(
                        rawHandlerPtr,
                        baseVA: baseVA,
                        layout: layout
                    ),
                        layout.executableFileRanges.contains(where: { $0.contains(handlerOffset) }),
                        handlerOffset + 4 <= UInt64(image.count)
                    {
                        let firstInsn = try image.readUInt32(at: handlerOffset)
                        if firstInsn == ARM64.pacibsp || firstInsn == ARM64.btiC {
                            handlerCandidates.append(handlerOffset)
                        }
                    }
                }
                cursor += 8
            }
        }

        guard let handlerOffset = handlerCandidates.only else {
            if handlerCandidates.isEmpty {
                throw PatchfinderError.noCandidate("sysctl_sysctl_name2oid oid_handler")
            }
            throw PatchfinderError.ambiguousCandidate(
                "sysctl_sysctl_name2oid oid_handler",
                offsets: handlerCandidates
            )
        }
        return handlerOffset
    }

    private struct Name2OIDSite {
        let name2oidOffset: UInt64
        let nameReg: UInt32
        let blSiteOffset: UInt64
        let strlenOffset: UInt64
        let stockBlWord: UInt32
        let existingCave: UInt64?
    }

    private func locateName2OIDStrlenSite(
        in image: BinaryImage,
        layout: MachOLayout,
        handlerOffset: UInt64
    ) throws -> Name2OIDSite {
        guard let handlerSegment = layout.executableFileRanges.first(where: {
            $0.contains(handlerOffset)
        }) else {
            throw PatchfinderError.noCandidate("sysctl_sysctl_name2oid executable segment")
        }

        let nextFunction = ARM64.nextFunctionStart(
            after: handlerOffset,
            in: image,
            layout: layout,
            limit: 0x300
        )
        let scanEnd = min(handlerSegment.upperBound, nextFunction)

        var sites: [Name2OIDSite] = []
        var visitedTargets = Set<UInt64>()
        var cursor = handlerOffset + 4
        while cursor + 4 <= scanEnd {
            let word = try image.readUInt32(at: cursor)
            if let callVA = layout.virtualAddress(forFileOffset: cursor),
               let targetVA = ARM64.branchLinkTarget(instruction: word, at: callVA),
               let targetOffset = layout.fileOffset(forVirtualAddress: targetVA),
               visitedTargets.insert(targetOffset).inserted,
               let site = try inspectName2OIDCandidate(
                   at: targetOffset,
                   in: image,
                   layout: layout
               )
            {
                sites.append(site)
            }
            cursor += 4
        }

        guard let site = sites.only else {
            if sites.isEmpty {
                throw PatchfinderError.noCandidate("name2oid strlen call site")
            }
            throw PatchfinderError.ambiguousCandidate(
                "name2oid strlen call site",
                offsets: sites.map(\.blSiteOffset)
            )
        }
        return site
    }

    /// Recognizes `name2oid(char *name, int *oid, size_t *lenp)`:
    ///
    /// ```
    /// ldrb  wT, [x0]                ; empty string fast-path -> ENOENT
    /// cbz   wT, <empty>
    /// pacibsp
    /// ... (prologue) ...
    /// mov   xName, x0               ; xName in x19..x28
    /// bl    <strlen | existingCave>
    /// add   xEnd, xName, x0         ; trailing-dot strip check
    /// ldurb wCh, [xEnd, #-1]
    /// cmp   wCh, #0x2e              ; '.'
    /// ```
    private func inspectName2OIDCandidate(
        at entry: UInt64,
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> Name2OIDSite? {
        guard let execRange = layout.executableFileRanges.first(where: { $0.contains(entry) }),
              entry + 0x58 <= execRange.upperBound
        else {
            return nil
        }

        // Verify `ldrb wT, [x0]`, `cbz wT, <empty>`, `pacibsp`.
        let w0 = try image.readUInt32(at: entry)
        let w1 = try image.readUInt32(at: entry + 4)
        let w2 = try image.readUInt32(at: entry + 8)
        guard let ldrb = Decoded.ldrbZeroOffset(w0),
              ldrb.rn == 0,
              let cbz = Decoded.cbz32(w1),
              cbz.rt == ldrb.rt,
              w2 == ARM64.pacibsp
        else {
            return nil
        }

        let searchEnd = min(execRange.upperBound, entry + 0x60)
        var cursor = entry + 12
        while cursor + 20 <= searchEnd {
            let movWord = try image.readUInt32(at: cursor)
            let blWord = try image.readUInt32(at: cursor + 4)
            let addWord = try image.readUInt32(at: cursor + 8)
            let ldurbWord = try image.readUInt32(at: cursor + 12)
            let cmpDotWord = try image.readUInt32(at: cursor + 16)

            if let mov = Decoded.movReg64(movWord),
               mov.rm == 0,
               mov.rd >= 19 && mov.rd <= 28,
               let blVA = layout.virtualAddress(forFileOffset: cursor + 4),
               let blTargetVA = ARM64.branchLinkTarget(instruction: blWord, at: blVA),
               let blTargetOffset = layout.fileOffset(forVirtualAddress: blTargetVA),
               let add = Decoded.addReg64(addWord),
               add.rn == mov.rd,
               add.rm == 0,
               let ldurb = Decoded.ldurbMinusOne(ldurbWord),
               ldurb.rn == add.rd,
               Decoded.cmpImm32(cmpDotWord, expectedImm: 0x2E) == ldurb.rt
            {
                let blSiteOffset = cursor + 4
                if let (existingCave, realStrlenOffset) = try detectExistingShim(
                    at: blTargetOffset,
                    in: image,
                    layout: layout
                ) {
                    let stockBl = try Self.encodeBranch(
                        from: blSiteOffset,
                        to: realStrlenOffset,
                        link: true,
                        layout: layout,
                        description: "stock name2oid bl strlen"
                    )
                    return Name2OIDSite(
                        name2oidOffset: entry,
                        nameReg: mov.rd,
                        blSiteOffset: blSiteOffset,
                        strlenOffset: realStrlenOffset,
                        stockBlWord: stockBl,
                        existingCave: existingCave
                    )
                }

                guard layout.executableFileRanges.contains(where: { $0.contains(blTargetOffset) }) else {
                    return nil
                }
                return Name2OIDSite(
                    name2oidOffset: entry,
                    nameReg: mov.rd,
                    blSiteOffset: blSiteOffset,
                    strlenOffset: blTargetOffset,
                    stockBlWord: blWord,
                    existingCave: nil
                )
            }
            cursor += 4
        }

        return nil
    }

    /// Detects whether `blTargetOffset` already points at a previously-applied
    /// 45-word hybrid sysctl alias shim (prologue + `bl <strlen>` + `cmp x0, #39`).
    private func detectExistingShim(
        at candidate: UInt64,
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> (cave: UInt64, strlenOffset: UInt64)? {
        let normalRanges = try normalKernelExecutableRanges(in: image, layout: layout)
        guard normalRanges.contains(where: {
            $0.lowerBound <= candidate && candidate + Self.shimWordCount * 4 <= $0.upperBound
        }) else {
            return nil
        }

        let w0 = try image.readUInt32(at: candidate)
        let w1 = try image.readUInt32(at: candidate + 4)
        let w2 = try image.readUInt32(at: candidate + 8)
        let w3 = try image.readUInt32(at: candidate + 12)
        let w4 = try image.readUInt32(at: candidate + 16)
        guard w0 == ARM64.pacibsp,
              w1 == 0xA9BF_7BFD, // stp x29, x30, [sp, #-0x10]!
              w2 == 0x9100_03FD, // mov x29, sp
              w4 == (0xF100_001F | (Self.sourceLength << 10)), // cmp x0, #39
              let blVA = layout.virtualAddress(forFileOffset: candidate + 12),
              let strlenVA = ARM64.branchLinkTarget(instruction: w3, at: blVA),
              let strlenOffset = layout.fileOffset(forVirtualAddress: strlenVA),
              layout.executableFileRanges.contains(where: { $0.contains(strlenOffset) })
        else {
            return nil
        }

        return (candidate, strlenOffset)
    }

    // MARK: - Zero-Data-Read ARM64e Shim Construction (45 Words)

    /// Builds the 45-word (180-byte) ARM64e shim:
    ///
    /// - `[0..3]`   `pacibsp; stp x29, x30, [sp, #-0x10]!; mov x29, sp; bl <strlen>`
    /// - `[4..5]`   `cmp x0, #39; b.ne done` (1-compare fast path for all other sysctls)
    /// - `[6..40]`  5 chunks × 7 words:
    ///              `ldr x8, [xName, #(i*8)]; movz/movk x9, #chunk[i]; cmp x8, x9; b.ne done`
    /// - `[41..42]` `strb wzr, [xName, #32]; mov x0, #32`
    /// - `[43..44]` `ldp x29, x30, [sp], #0x10; retab`
    ///
    /// Preserves all callee-saved registers (`x19..x28`), uses only `x8`/`x9`
    /// scratch registers, reads strictly within `[xName, xName+39]` (guaranteed
    /// valid once `strlen(xName) == 39`), and reads zero bytes from `__TEXT_EXEC`.
    private func buildShim(
        site: Name2OIDSite,
        cave: UInt64,
        layout: MachOLayout
    ) throws -> [UInt32] {
        let doneIndex = Int(Self.shimWordCount) - 2 // word [43]
        let blStrlen = try Self.encodeBranch(
            from: cave + 3 * 4,
            to: site.strlenOffset,
            link: true,
            layout: layout,
            description: "hybrid sysctl shim bl strlen"
        )

        var words: [UInt32] = []
        words.reserveCapacity(Int(Self.shimWordCount))

        // [0..5]: Prologue, strlen, length fast-path check.
        words.append(ARM64.pacibsp)                             // [0] pacibsp
        words.append(0xA9BF_7BFD)                               // [1] stp x29, x30, [sp, #-0x10]!
        words.append(0x9100_03FD)                               // [2] mov x29, sp
        words.append(blStrlen)                                  // [3] bl <strlen>
        words.append(0xF100_001F | (Self.sourceLength << 10))   // [4] cmp x0, #39
        words.append(Self.encodeBNe(fromIndex: words.count, toIndex: doneIndex)) // [5] b.ne done

        // [6..40]: 5x 64-bit inline immediate comparison.
        for (chunkIndex, expected) in Self.sourceChunks.enumerated() {
            let byteOffset = UInt32(chunkIndex * 8)
            words.append(Encoded.ldrImm64(rt: 8, rn: site.nameReg, byteOffset: byteOffset))
            words.append(Encoded.movz64(rd: 9, imm16: UInt32(expected & 0xFFFF), shift16: 0))
            words.append(Encoded.movk64(rd: 9, imm16: UInt32((expected >> 16) & 0xFFFF), shift16: 1))
            words.append(Encoded.movk64(rd: 9, imm16: UInt32((expected >> 32) & 0xFFFF), shift16: 2))
            words.append(Encoded.movk64(rd: 9, imm16: UInt32((expected >> 48) & 0xFFFF), shift16: 3))
            words.append(0xEB09_011F) // cmp x8, x9
            words.append(Self.encodeBNe(fromIndex: words.count, toIndex: doneIndex))
        }

        // [41..42]: Truncate "_public" suffix in place and return length 32.
        words.append(Encoded.strbZero(rn: site.nameReg, byteOffset: Self.targetLength))
        words.append(Encoded.movz64(rd: 0, imm16: Self.targetLength, shift16: 0))

        // [43..44]: Epilogue.
        precondition(words.count == doneIndex)
        words.append(0xA8C1_7BFD)                               // [43] ldp x29, x30, [sp], #0x10
        words.append(0xD65F_0FFF)                               // [44] retab

        precondition(UInt64(words.count) == Self.shimWordCount)
        return words
    }

    // MARK: - Padding Cave Allocation

    /// Claims a 45-word cave near the start (`+0x100` guard slack) of the
    /// largest unclaimed zero-filled run in `com.apple.kernel` `__TEXT_EXEC`
    /// (never `__PPLTEXT`). Reserving `tailReserveWords` at the end of the run
    /// guarantees disjointness from tail-allocating shims such as
    /// `KernelExecSetuidResolver`.
    private func resolvePaddingCave(
        blSiteOffset: UInt64,
        strlenOffset: UInt64,
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> UInt64 {
        let executableRanges = try normalKernelExecutableRanges(in: image, layout: layout)
        let minimumWords = Self.headSlackWords + Self.shimWordCount + Self.tailReserveWords
        var candidates: [(offset: UInt64, words: UInt64)] = []

        for range in executableRanges {
            var offset = (range.lowerBound + 3) & ~UInt64(3)
            var runStart: UInt64?
            while offset + 4 <= range.upperBound {
                if try image.readUInt32(at: offset) == 0 {
                    if runStart == nil { runStart = offset }
                } else {
                    if let start = runStart {
                        let words = (offset - start) / 4
                        if words >= minimumWords, start > range.lowerBound {
                            candidates.append((start, words))
                        }
                    }
                    runStart = nil
                }
                offset += 4
            }
            if let start = runStart {
                let words = (offset - start) / 4
                if words >= minimumWords, start > range.lowerBound {
                    candidates.append((start, words))
                }
            }
        }

        // Largest-first so we pick the large kernel zero run, taking its head+0x100
        // (leaving the tail free for `KernelExecSetuidResolver`).
        candidates.sort { $0.words == $1.words ? $0.offset < $1.offset : $0.words > $1.words }

        for candidate in candidates {
            let cave = candidate.offset + Self.headSlackWords * 4
            let reserved = cave..<(cave + Self.shimWordCount * 4)
            let canCallCave = (try? Self.encodeBranch(
                from: blSiteOffset,
                to: cave,
                link: true,
                layout: layout,
                description: "bl-to-cave reachability"
            )) != nil
            let canCallStrlen = (try? Self.encodeBranch(
                from: cave + 3 * 4,
                to: strlenOffset,
                link: true,
                layout: layout,
                description: "cave-to-strlen reachability"
            )) != nil
            guard canCallCave, canCallStrlen else { continue }
            if try isUnclaimedCave(reserved, in: image, layout: layout) {
                return cave
            }
        }

        throw PatchfinderError.noCandidate("reachable unclaimed padding cave for hybrid sysctl shim")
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
                let initProt = try image.readUInt32(at: innerOffset + 60)
                if (initProt & 0x4) != 0 && segName == "__TEXT_EXEC" && fileSize > 0 {
                    ranges.append(fileOff..<(fileOff + fileSize))
                }
            }
            innerOffset += cmdSize
        }
        return ranges.isEmpty ? layout.executableFileRanges : ranges
    }

    private func isUnclaimedCave(
        _ reserved: Range<UInt64>,
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> Bool {
        for range in layout.executableFileRanges {
            var offset = (range.lowerBound + 3) & ~UInt64(3)
            while offset + 4 <= range.upperBound {
                let word = try image.readUInt32(at: offset)
                if let va = layout.virtualAddress(forFileOffset: offset) {
                    if let targetVA = ARM64.directBranchTarget(instruction: word, at: va)
                        ?? ARM64.branchLinkTarget(instruction: word, at: va),
                       let targetOff = layout.fileOffset(forVirtualAddress: targetVA),
                       reserved.contains(targetOff)
                    {
                        return false
                    }
                }
                offset += 4
            }
        }
        return true
    }

    // MARK: - Pointer & String Helpers

    private func standaloneCStringOffsets(for text: String, in image: BinaryImage) -> [UInt64] {
        image.findAll(utf8: text, nulTerminated: true).filter { offset in
            if offset == 0 { return true }
            return (try? image.bytes(at: offset - 1, count: 1).first) == 0
        }
    }

    /// Resolves either an unchained virtual address or a
    /// `DYLD_CHAINED_PTR_64_KERNEL_CACHE` entry (`baseVA + (raw & 0x3FFF_FFFF)`).
    private func resolveKernelPointer(
        _ raw: UInt64,
        baseVA: UInt64,
        layout: MachOLayout
    ) -> UInt64? {
        guard raw != 0 else { return nil }
        if let direct = layout.fileOffset(forVirtualAddress: raw) {
            return direct
        }
        let targetOffset = raw & 0x3FFF_FFFF
        guard targetOffset != 0 else { return nil }
        let (chainedVA, overflow) = baseVA.addingReportingOverflow(targetOffset)
        guard !overflow else { return nil }
        return layout.fileOffset(forVirtualAddress: chainedVA)
    }

    // MARK: - Instruction Encoders & Decoders

    private static func encodeBranch(
        from source: UInt64,
        to destination: UInt64,
        link: Bool,
        layout: MachOLayout,
        description: String
    ) throws -> UInt32 {
        guard let srcVA = layout.virtualAddress(forFileOffset: source),
              let dstVA = layout.virtualAddress(forFileOffset: destination)
        else {
            throw PatchfinderError.invalidPatch(id: name, reason: "branch out of range: \(description)")
        }
        let delta = Int64(bitPattern: dstVA &- srcVA)
        guard delta % 4 == 0 else {
            throw PatchfinderError.invalidPatch(id: name, reason: "unaligned branch: \(description)")
        }
        let imm26 = delta >> 2
        guard imm26 >= -(1 << 25), imm26 < (1 << 25) else {
            throw PatchfinderError.invalidPatch(id: name, reason: "branch out of range: \(description)")
        }
        let opcode: UInt32 = link ? 0x9400_0000 : 0x1400_0000
        return opcode | (UInt32(bitPattern: Int32(imm26)) & 0x03FF_FFFF)
    }

    private static func encodeBNe(fromIndex: Int, toIndex: Int) -> UInt32 {
        let delta = Int32(toIndex - fromIndex)
        precondition(delta >= -(1 << 18) && delta < (1 << 18))
        return 0x5400_0001 | ((UInt32(bitPattern: delta) & 0x7FFFF) << 5)
    }

    private enum Encoded {
        static func ldrImm64(rt: UInt32, rn: UInt32, byteOffset: UInt32) -> UInt32 {
            precondition(byteOffset % 8 == 0 && (byteOffset / 8) < 0x1000)
            return 0xF940_0000 | ((byteOffset / 8) << 10) | ((rn & 0x1F) << 5) | (rt & 0x1F)
        }

        static func movz64(rd: UInt32, imm16: UInt32, shift16: UInt32) -> UInt32 {
            precondition(imm16 <= 0xFFFF && shift16 < 4)
            return 0xD280_0000 | (shift16 << 21) | (imm16 << 5) | (rd & 0x1F)
        }

        static func movk64(rd: UInt32, imm16: UInt32, shift16: UInt32) -> UInt32 {
            precondition(imm16 <= 0xFFFF && shift16 < 4)
            return 0xF280_0000 | (shift16 << 21) | (imm16 << 5) | (rd & 0x1F)
        }

        static func strbZero(rn: UInt32, byteOffset: UInt32) -> UInt32 {
            precondition(byteOffset < 0x1000)
            return 0x3900_0000 | (byteOffset << 10) | ((rn & 0x1F) << 5) | 31
        }
    }

    private enum Decoded {
        /// `LDRB Wt, [Xn]` (`imm12 == 0`).
        static func ldrbZeroOffset(_ word: UInt32) -> (rt: UInt32, rn: UInt32)? {
            guard (word & 0xFFFF_FC00) == 0x3940_0000 else { return nil }
            let rt = word & 0x1F
            let rn = (word >> 5) & 0x1F
            guard rt < 31, rn < 31 else { return nil }
            return (rt, rn)
        }

        /// `CBZ Wt, <label>`.
        static func cbz32(_ word: UInt32) -> (rt: UInt32, imm19: Int32)? {
            guard (word & 0xFF00_0000) == 0x3400_0000 else { return nil }
            let rt = word & 0x1F
            guard rt < 31 else { return nil }
            let raw = Int32((word >> 5) & 0x7FFFF)
            let signed = (raw << 13) >> 13
            return (rt, signed)
        }

        /// `MOV Xd, Xm` (`ORR Xd, XZR, Xm`).
        static func movReg64(_ word: UInt32) -> (rd: UInt32, rm: UInt32)? {
            guard (word & 0xFFE0_FFE0) == 0xAA00_03E0 else { return nil }
            let rd = word & 0x1F
            let rm = (word >> 16) & 0x1F
            guard rd < 31, rm < 31 else { return nil }
            return (rd, rm)
        }

        /// `ADD Xd, Xn, Xm` (unshifted).
        static func addReg64(_ word: UInt32) -> (rd: UInt32, rn: UInt32, rm: UInt32)? {
            guard (word & 0xFFE0_FC00) == 0x8B00_0000 else { return nil }
            let rd = word & 0x1F
            let rn = (word >> 5) & 0x1F
            let rm = (word >> 16) & 0x1F
            guard rd < 31, rn < 31, rm < 31 else { return nil }
            return (rd, rn, rm)
        }

        /// `LDURB Wt, [Xn, #-1]` (`imm9 = 0x1FF`).
        static func ldurbMinusOne(_ word: UInt32) -> (rt: UInt32, rn: UInt32)? {
            guard (word & 0xFFFF_FC00) == 0x385F_F000 else { return nil }
            let rt = word & 0x1F
            let rn = (word >> 5) & 0x1F
            guard rt < 31, rn < 31 else { return nil }
            return (rt, rn)
        }

        /// `CMP Wn, #imm12` (`SUBS WZR, Wn, #imm12`, unshifted). Returns `rn` on match.
        static func cmpImm32(_ word: UInt32, expectedImm: UInt32) -> UInt32? {
            let expectedFixed = 0x7100_001F | ((expectedImm & 0xFFF) << 10)
            guard (word & 0xFFFF_FC1F) == expectedFixed else { return nil }
            let rn = (word >> 5) & 0x1F
            return rn < 31 ? rn : nil
        }
    }
}

private extension Collection {
    var only: Element? { count == 1 ? first : nil }
}
