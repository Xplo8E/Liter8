import Foundation

/// The small normal-boot policy family that is independent of SEP and MACF:
/// two persona rejection branches and the USB restore-mode predicate.
///
/// This is deliberately separate from `KernelRestoreResolver`. A restore or
/// ramdisk boot already has `rd=md0`, so forcing restore mode there is redundant,
/// while the persona override is needed only by normal userland package tools.
public struct KernelBootPolicyResolver: Sendable {
    public static let name = "kernel-boot-policy"

    /// The USB restore-mode predicate is a separate family in the same plan.
    /// It is resolved from the `rd`/`rootdev` boot-argument string cluster, so a
    /// caller that only wants the persona guards (unit tests, focused
    /// diagnosis) can leave it out. Production composition always includes it.
    private let includeRestoreMode: Bool

    public init(includeRestoreMode: Bool = true) {
        self.includeRestoreMode = includeRestoreMode
    }

    public func resolve(in image: BinaryImage) throws -> [PatchRecord] {
        let layout = try MachOLayout(image: image)
        return try personaGuards(in: image, layout: layout)
            + (includeRestoreMode ? restoreModeStub(in: image, layout: layout) : [])
    }

    // MARK: - spawn_validate_persona

    /// Find the narrow non-root UID/GID rejection at the end of
    /// `spawn_validate_persona`.
    ///
    /// Source-level shape (xnu-11417 `bsd/kern/kern_exec.c`):
    ///
    ///     load sibling field at +0x18; CBZ continue
    ///     load persona UID at +0x08; CBZ deny
    ///     load persona GID at +0x0c; CBZ deny
    ///     fallthrough: the release tail
    ///     deny:        result = 1
    ///     accept:      result = 0
    ///
    /// Both patched branches must test the register just loaded, use the same
    /// base object, and land on the same `mov wN,#1` deny block. This avoids
    /// turning a generic pair of nearby CBZ instructions into a patch.
    ///
    /// The accept result is matched either immediately after the second branch
    /// (the iOS 27 codegen, where `mov wN,#0` falls through into the deny block)
    /// or at the end of the release tail that branches back into the deny
    /// block's own epilogue (the iOS 18 / A12 codegen, see
    /// `acceptResultAfterReleaseTail`).
    private func personaGuards(in image: BinaryImage, layout: MachOLayout) throws -> [PatchRecord] {
        var matches: [(uid: UInt64, gid: UInt64, accept: String)] = []

        for range in layout.executableFileRanges {
            var offset = (range.lowerBound + 3) & ~UInt64(3)
            while offset + 24 <= range.upperBound {
                let siblingLoad = try image.readUInt32(at: offset)
                let siblingBranch = try image.readUInt32(at: offset + 4)
                let uidLoad = try image.readUInt32(at: offset + 8)
                let uidBranch = try image.readUInt32(at: offset + 12)
                let gidLoad = try image.readUInt32(at: offset + 16)
                let gidBranch = try image.readUInt32(at: offset + 20)

                guard let sibling = decodeLDRWUnsigned(siblingLoad), sibling.byteOffset == 0x18,
                      isCBZW(siblingBranch, register: sibling.destination),
                      let uid = decodeLDRWUnsigned(uidLoad), uid.byteOffset == 0x08,
                      let gid = decodeLDRWUnsigned(gidLoad), gid.byteOffset == 0x0C,
                      uid.base == gid.base,
                      isCBZW(uidBranch, register: uid.destination),
                      isCBZW(gidBranch, register: gid.destination),
                      let uidAddress = layout.virtualAddress(forFileOffset: offset + 12),
                      let gidAddress = layout.virtualAddress(forFileOffset: offset + 20),
                      let uidTargetAddress = ARM64.conditionalTarget(
                        instruction: uidBranch,
                        at: uidAddress
                      ),
                      let gidTargetAddress = ARM64.conditionalTarget(
                        instruction: gidBranch,
                        at: gidAddress
                      ),
                      uidTargetAddress == gidTargetAddress,
                      let denyOffset = layout.fileOffset(forVirtualAddress: uidTargetAddress),
                      denyOffset + 4 <= UInt64(image.count)
                else {
                    offset += 4
                    continue
                }

                // The deny block rejects the request with result one. Both the
                // accepted and the rejected path must produce the same register,
                // so the CFG meaning is explicit.
                let deny = try image.readUInt32(at: denyOffset)
                let resultRegister = deny & 0x1F
                guard deny == 0x5280_0020 | resultRegister else {
                    offset += 4
                    continue
                }

                let accept = try image.readUInt32(at: offset + 24)
                if accept == 0x5280_0000 | resultRegister {
                    matches.append((offset + 12, offset + 20, "falls through into the deny block"))
                } else if let acceptSite = try acceptResultAfterReleaseTail(
                    in: image,
                    layout: layout,
                    from: offset + 24,
                    resultRegister: resultRegister,
                    epilogueAddress: uidTargetAddress + 4
                ) {
                    matches.append((offset + 12, offset + 20, "branches to the deny block epilogue from \(acceptSite.hex)"))
                }
                offset += 4
            }
        }

        guard let match = matches.only else {
            if matches.isEmpty { throw PatchfinderError.noCandidate("spawn_validate_persona sibling guards") }
            throw PatchfinderError.ambiguousCandidate(
                "spawn_validate_persona sibling guards",
                offsets: matches.flatMap { [$0.uid, $0.gid] }
            )
        }
        return try [
            wordPatch(
                id: "kernel.persona.uid-zero",
                offset: match.uid,
                replacement: ARM64.nop,
                summary: "Allow the persona UID override to be zero",
                evidence: [
                    "LDR Wn,[persona,#8] followed by CBZ Wn",
                    "UID and GID branches share the same result-one deny block",
                    "accept result \(match.accept)",
                ],
                image: image
            ),
            wordPatch(
                id: "kernel.persona.gid-zero",
                offset: match.gid,
                replacement: ARM64.nop,
                summary: "Allow the persona GID override to be zero",
                evidence: [
                    "LDR Wn,[persona,#0xc] followed by CBZ Wn",
                    "shared target writes result one while the accepted path writes result zero in the same register",
                ],
                image: image
            ),
        ]
    }

    /// iOS 18 / A12 codegen: the accepted path is not the word after the
    /// second branch.
    ///
    /// Measured on 22H390 (xnu-11417.140.69) at 0x13110e0: after the two CBZs
    /// the function releases the persona it looked up and only then writes the
    /// accepted result:
    ///
    ///     0x13110e0  ldr  w8, [x21, #0x18]   ; sibling gate (kauth_cred_issuser)
    ///     0x13110e4  cbz  w8,  0x13110f8     ; allow
    ///     0x13110e8  ldr  w8, [x20, #8]      ; pspi_uid
    ///     0x13110ec  cbz  w8,  0x13110a0     ; deny
    ///     0x13110f0  ldr  w8, [x20, #0xc]    ; pspi_gid
    ///     0x13110f4  cbz  w8,  0x13110a0     ; deny
    ///     0x13110f8  mov  x8, #0            ; release tail (persona refcount)
    ///     ...                                               persona_put
    ///     0x1311114  mov  w0, #0            ; accepted result
    ///     0x1311118  b    0x13110a4         ; the deny block's own epilogue
    ///
    /// So the accept site is identified by its destination register and by the
    /// fact that it branches to exactly the instruction after `mov wN,#1`, the
    /// shared frame restore. The window is bounded, the epilogue must really be
    /// an epilogue, and the site must be unique.
    private func acceptResultAfterReleaseTail(
        in image: BinaryImage,
        layout: MachOLayout,
        from start: UInt64,
        resultRegister: UInt32,
        epilogueAddress: UInt64
    ) throws -> UInt64? {
        guard let epilogueOffset = layout.fileOffset(forVirtualAddress: epilogueAddress),
              try returnsWithoutBranch(from: epilogueOffset, in: image)
        else { return nil }

        var sites: [UInt64] = []
        var cursor = start
        while cursor + 8 <= UInt64(image.count) && cursor < start + 0x100 {
            let word = try image.readUInt32(at: cursor)
            let next = try image.readUInt32(at: cursor + 4)
            if word == 0x5280_0000 | resultRegister,
               next & 0xFC00_0000 == 0x1400_0000,   // plain B only: BL (0x9400_0000) is a call, not a shared exit
               let source = layout.virtualAddress(forFileOffset: cursor + 4),
               let target = ARM64.directBranchTarget(instruction: next, at: source),
               target == epilogueAddress
            {
                sites.append(cursor)
            }
            cursor += 4
        }
        return sites.only
    }

    /// Straight-line run of at most twelve words that reaches an authenticated
    /// return without branching. This is what makes the deny block's successor
    /// the shared function epilogue rather than arbitrary code.
    private func returnsWithoutBranch(from offset: UInt64, in image: BinaryImage) throws -> Bool {
        var cursor = offset
        for _ in 0..<12 {
            guard cursor + 4 <= UInt64(image.count) else { return false }
            let word = try image.readUInt32(at: cursor)
            if word == 0xD65F_0FFF || word == 0xD65F_03C0 || word == 0xD65F_0BFF {
                return true
            }
            if isBranchLike(word) { return false }
            cursor += 4
        }
        return false
    }

    private func isBranchLike(_ word: UInt32) -> Bool {
        word & 0x7C00_0000 == 0x1400_0000        // B / BL
            || word & 0xFF00_0010 == 0x5400_0000  // B.cond
            || word & 0x7C00_0000 == 0x3400_0000  // CBZ / CBNZ
            || word & 0x7C00_0000 == 0x3600_0000  // TBZ / TBNZ
            || word & 0xFE00_0000 == 0xD600_0000  // BR / BLR / RET family
    }

    // MARK: - isDeviceInRestoreMode

    /// Locate the restore-mode predicate through the `rd`/`rootdev` boot-arg
    /// cluster and its two sibling `PE_parse_boot_argn` calls.
    ///
    /// Searching for the two letters "rd" alone would be garbage: the
    /// kernelcache contains many such substrings. The surrounding string
    /// cluster identifies the correct literal, and the call/data-flow checks
    /// identify which of its xrefs is the actual boolean predicate.
    private func restoreModeStub(in image: BinaryImage, layout: MachOLayout) throws -> [PatchRecord] {
        let prefix = "1211111212221212111111111111111111111"
        let cluster = Data((prefix + "\0rd\0rootdev\0-restore\0%02X").utf8)
        let clusters = image.findAll(cluster)
        guard let clusterOffset = clusters.only else {
            if clusters.isEmpty { throw PatchfinderError.missingAnchor("rd/rootdev boot-argument cluster") }
            throw PatchfinderError.ambiguousAnchor("rd/rootdev boot-argument cluster", count: clusters.count)
        }
        let rdOffset = clusterOffset + UInt64(prefix.utf8.count + 1)
        let references = try layout.adrpAddReferences(toFileOffset: rdOffset)
        var candidates: [UInt64] = []

        for reference in references {
            guard let firstCall = try parseBootArgumentCall(
                afterAdd: reference.addOffset,
                in: image,
                layout: layout
            ),
            let functionStart = try? nearestFunctionEntry(
                beforeOrAt: reference.adrpOffset,
                maximumDistance: 0x100,
                in: image,
                layout: layout
            ),
            functionStart >= 4,
            try image.readUInt32(at: functionStart - 4) == 0xD65F_0FFF // RETAB
            else { continue }

            // The predicate parses both `rd` and `rootdev` into the same local
            // buffer using the same helper. A lone boot-arg parser elsewhere
            // in the kernel therefore cannot satisfy this check.
            var foundSibling = false
            var cursor = firstCall + 4
            let limit = min(reference.addOffset + 0x40, UInt64(image.count) - 16)
            while cursor <= limit {
                if isADRPX0(try image.readUInt32(at: cursor)),
                   isADDX0X0(try image.readUInt32(at: cursor + 4)),
                   let siblingCall = try parseBootArgumentCall(
                    afterAdd: cursor + 4,
                    in: image,
                    layout: layout
                   ),
                   try directCallTarget(at: siblingCall, in: image, layout: layout)
                    == directCallTarget(at: firstCall, in: image, layout: layout)
                {
                    foundSibling = true
                    break
                }
                cursor += 4
            }
            if foundSibling { candidates.append(functionStart) }
        }

        let uniqueCandidates = Array(Set(candidates)).sorted()
        guard let entry = uniqueCandidates.only else {
            if uniqueCandidates.isEmpty { throw PatchfinderError.noCandidate("isDeviceInRestoreMode") }
            throw PatchfinderError.ambiguousCandidate("isDeviceInRestoreMode", offsets: uniqueCandidates)
        }
        // Write from the prologue so a BTI landing pad, when the build has one,
        // stays intact for any indirect branch to this predicate.
        let start = ARM64.stubStart(atEntry: entry, in: image)
        return try [
            wordPatch(
                id: "kernel.usb.restore-mode-result",
                offset: start,
                replacement: ARM64.movX0One,
                summary: "Report restore mode to the USB Restricted Mode policy",
                evidence: [
                    "unique rd/rootdev/-restore boot-argument string cluster",
                    "function owns sibling rd and rootdev parser calls to the same helper",
                    "arm64e entry follows RETAB",
                ],
                image: image
            ),
            wordPatch(
                id: "kernel.usb.restore-mode-return",
                offset: start + 4,
                replacement: ARM64.ret,
                summary: "Return the forced restore-mode result",
                evidence: ["paired entry-point stub"],
                image: image
            ),
        ]
    }

    /// Validate `ADD materialized-string; MOV X1,SP; MOV W2,#0x20; BL parser`
    /// and return the BL file offset.
    private func parseBootArgumentCall(
        afterAdd addOffset: UInt64,
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> UInt64? {
        guard addOffset + 16 <= UInt64(image.count),
              try image.readUInt32(at: addOffset + 4) == 0x9100_03E1, // MOV X1,SP
              try image.readUInt32(at: addOffset + 8) == 0x5280_0402, // MOV W2,#0x20
              try directCallTarget(at: addOffset + 12, in: image, layout: layout) != nil
        else { return nil }
        return addOffset + 12
    }

    /// Nearest function entry before the boot-argument xref.
    ///
    /// This returns the address a caller would branch to, which on a
    /// BTI-enabled build is the `BTI C` pad rather than the `PACIBSP`. The
    /// predecessor test below depends on that: the word before the entry must
    /// be the previous function's terminator, not this function's landing pad.
    private func nearestFunctionEntry(
        beforeOrAt offset: UInt64,
        maximumDistance: UInt64,
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> UInt64 {
        guard layout.executableFileRanges.contains(where: { $0.contains(offset) }) else {
            throw PatchfinderError.noCandidate("executable range for boot-argument xref")
        }
        guard let start = ARM64.functionStart(
            beforeOrAt: offset,
            in: image,
            layout: layout,
            limit: maximumDistance
        ) else {
            throw PatchfinderError.noCandidate("PACIBSP before boot-argument xref")
        }
        return start
    }

    private func directCallTarget(
        at offset: UInt64,
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> UInt64? {
        guard let sourceAddress = layout.virtualAddress(forFileOffset: offset),
              let targetAddress = ARM64.branchLinkTarget(
                instruction: try image.readUInt32(at: offset),
                at: sourceAddress
              )
        else { return nil }
        return layout.fileOffset(forVirtualAddress: targetAddress)
    }

    private func decodeLDRWUnsigned(_ instruction: UInt32) -> (destination: UInt32, base: UInt32, byteOffset: UInt32)? {
        guard instruction & 0xFFC0_0000 == 0xB940_0000 else { return nil } // LDR Wt,[Xn,#imm]
        return (
            destination: instruction & 0x1F,
            base: (instruction >> 5) & 0x1F,
            byteOffset: ((instruction >> 10) & 0xFFF) * 4
        )
    }

    private func isCBZW(_ instruction: UInt32, register: UInt32) -> Bool {
        instruction & 0xFF00_001F == 0x3400_0000 | register // CBZ Wregister,<target>
    }

    private func isADRPX0(_ instruction: UInt32) -> Bool {
        instruction & 0x9F00_001F == 0x9000_0000 // ADRP X0,<page>
    }

    private func isADDX0X0(_ instruction: UInt32) -> Bool {
        instruction & 0xFFC0_03FF == 0x9100_0000 // ADD X0,X0,#imm
    }

    private func wordPatch(
        id: String,
        offset: UInt64,
        replacement: UInt32,
        summary: String,
        evidence: [String],
        image: BinaryImage
    ) throws -> PatchRecord {
        PatchRecord(
            id: id,
            component: "kernelcache",
            offset: offset,
            original: try image.readUInt32(at: offset),
            replacement: replacement,
            summary: summary,
            evidence: evidence
        )
    }
}

private extension Collection {
    var only: Element? { count == 1 ? first : nil }
}
