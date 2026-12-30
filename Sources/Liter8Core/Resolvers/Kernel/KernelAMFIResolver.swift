import Foundation

/// Resolves the restore path's AMFI and code-signing patches from code shape.
///
/// The resolver intentionally returns individual instruction patches. That
/// keeps the guarded applier honest: every word is checked against the input
/// image before any output is written, and the resulting manifest explains
/// which part of a multi-instruction stub changed.
struct KernelAMFIResolver: Sendable {
    /// Variant key for the launch-constraint stub payload. Nothing here reads a
    /// build ID: the profile registry has already mapped the embedded XNU
    /// fingerprint to a payload name, and an image it does not know simply has
    /// no variant and takes the current stub.
    static let launchConstraintsVariantKey = "kernel-amfi-launch-constraints"

    /// The two recorded shapes of the launch-constraint stub.
    ///
    /// `padSafe` supplies a `bti c` landing pad for a bare `PACIBSP` entry.
    /// `legacy` is the two-word form that shipped before that pad was noticed:
    /// it writes from `ARM64.stubStart`, which is `entry + 4` when the compiler
    /// emitted `bti c; pacibsp` and `entry` otherwise. The n104 builds measured
    /// with the two-word form are hardware- and Python-reference-validated on
    /// those exact bytes, so their profiles keep `legacy`; a build with no
    /// registered variant gets `padSafe`.
    enum LaunchConstraintsPayload: String, Sendable {
        case padSafe = "launch-constraints-return-zero-v2"
        case legacy = "launch-constraints-return-zero-v1"
    }

    func resolve(in image: BinaryImage) throws -> [PatchRecord] {
        let layout = try MachOLayout(image: image)
        return try trustCacheStub(in: image, layout: layout)
            + launchConstraintsStub(in: image, layout: layout)
            + debuggerStub(in: image, layout: layout)
            + developerModeStub(in: image, layout: layout)
            + [postValidationCompare(in: image, layout: layout)]
            + dyldPolicyCalls(in: image, layout: layout)
    }

    // MARK: - AMFIIsCDHashInTrustCache

    /// Locate AMFI's trust-cache query by its out-parameter data flow rather
    /// than by a fixed prologue offset. On beta 4 the caller supplies that
    /// out-parameter in x3; older implementations used x2, so the register is
    /// decoded from the function body and reused by the generated stub.
    private func trustCacheStub(in image: BinaryImage, layout: MachOLayout) throws -> [PatchRecord] {
        var hits: [(start: UInt64, outRegister: UInt32)] = []

        image.withRawBuffer { raw in
            let imageEnd = UInt64(raw.count)
            // Keep the original 0x40 scan window while reading up to 24 words
            // only inside image bounds (matching prior `readUInt32` safety).
            for range in layout.executableFileRanges {
                let upper = min(range.upperBound, imageEnd)
                guard upper > range.lowerBound, upper - range.lowerBound >= 0x40 else { continue }
                let lastStart = Int(upper - 0x40)
                var start = Int((range.lowerBound + 3) & ~UInt64(3))
                while start <= lastStart {
                    let word0 = UInt32(littleEndian: raw.loadUnaligned(
                        fromByteOffset: start,
                        as: UInt32.self
                    ))
                    guard word0 == 0xD503_237F else { // PACIBSP
                        start += 4
                        continue
                    }
                    let availableWords = min(24, (Int(imageEnd) - start) / 4)
                    // Only inspect `mov x19, xN` (0xAA00_03F3 | (N << 16)) up to the
                    // first nested PACIBSP, matching `!words[1..<saveIndex].contains(PACIBSP)`.
                    var seenRegisters: UInt32 = 0
                    for saveIndex in 1..<availableWords {
                        let w = UInt32(littleEndian: raw.loadUnaligned(
                            fromByteOffset: start + saveIndex * 4,
                            as: UInt32.self
                        ))
                        if w == 0xD503_237F { break } // nested PACIBSP/function start
                        guard w & 0xFFE0_FFFF == 0xAA00_03F3 else { continue }
                        let outRegister = (w >> 16) & 0x1F
                        guard outRegister < 31 else { continue }
                        let regBit = UInt32(1) << outRegister
                        // Preserve `words.firstIndex(of: saveOutParameter)` semantics:
                        // evaluate only the earliest occurrence for each register.
                        if (seenRegisters & regBit) != 0 { continue }
                        seenRegisters |= regBit

                        let passStackSlot = 0x9100_03E0 | outRegister // mov xN, sp
                        var zeroIndex: Int?
                        for i in (saveIndex + 1)..<availableWords {
                            let iw = UInt32(littleEndian: raw.loadUnaligned(
                                fromByteOffset: start + i * 4,
                                as: UInt32.self
                            ))
                            if iw & 0xFFC0_7FFF == 0xA900_7FFF { zeroIndex = i; break }
                        }
                        guard let z = zeroIndex else { continue }

                        var stackIndex: Int?
                        for i in (z + 1)..<availableWords {
                            let iw = UInt32(littleEndian: raw.loadUnaligned(
                                fromByteOffset: start + i * 4,
                                as: UInt32.self
                            ))
                            if iw == passStackSlot { stackIndex = i; break }
                        }
                        guard let s = stackIndex else { continue }

                        var callIndex: Int?
                        for i in (s + 1)..<availableWords {
                            let iw = UInt32(littleEndian: raw.loadUnaligned(
                                fromByteOffset: start + i * 4,
                                as: UInt32.self
                            ))
                            if iw & 0xFC00_0000 == 0x9400_0000 { callIndex = i; break }
                        }
                        guard let c = callIndex else { continue }

                        var resultIndex: Int?
                        for i in (c + 1)..<availableWords {
                            let iw = UInt32(littleEndian: raw.loadUnaligned(
                                fromByteOffset: start + i * 4,
                                as: UInt32.self
                            ))
                            if iw == 0xAA00_03F4 { resultIndex = i; break } // mov x20, x0
                        }
                        guard let r = resultIndex else { continue }

                        let checkEnd = min(availableWords, r + 8)
                        var hasCbnz = false
                        var hasCbz = false
                        for i in (r + 1)..<checkEnd {
                            let iw = UInt32(littleEndian: raw.loadUnaligned(
                                fromByteOffset: start + i * 4,
                                as: UInt32.self
                            ))
                            if iw & 0x7F00_001F == 0x3500_0000 { hasCbnz = true } // cbnz w0
                            if iw & 0xFF00_001F == 0xB400_0013 { hasCbz = true }  // cbz x19
                            if hasCbnz && hasCbz { break }
                        }
                        if hasCbnz && hasCbz {
                            hits.append((UInt64(start), outRegister))
                        }
                    }
                    start += 4
                }
            }
        }
        hits.sort { $0.start == $1.start ? $0.outRegister < $1.outRegister : $0.start < $1.start }

        let hit = try hits.uniqueCandidate("AMFI trust-cache function", offsets: { $0.map(\.start) })

        let replacements: [UInt32] = [
            0xD503_245F,                         // bti c
            ARM64.movX0One,                      // mov x0, #1
            0xB400_0040 | hit.outRegister,       // cbz xN, +8
            0xF900_0000 | (hit.outRegister << 5),// str x0, [xN]
            ARM64.ret,
        ]
        return try replacements.enumerated().map { index, replacement in
            let offset = hit.start + UInt64(index * 4)
            return try wordPatch(
                id: "kernel.amfi.trust-cache.\(index)",
                offset: offset,
                replacement: replacement,
                summary: "Make AMFI trust-cache lookup succeed (word \(index + 1)/5)",
                evidence: [
                    "unique PACIBSP function with saved x\(hit.outRegister) out-parameter",
                    "stack result is passed to a lookup call and followed by result/out-parameter guards",
                ],
                image: image
            )
        }
    }

    // MARK: - Small entry-point stubs

    /// One word of the launch-constraint stub, keyed from the function entry.
    struct LaunchConstraintsWord: Equatable, Sendable {
        let id: String
        let delta: UInt64
        let replacement: UInt32
        let summary: String
        var evidence: [String]
    }

    /// The words the launch-constraint stub writes, decided by the entry shape.
    ///
    /// This function has zero direct callers: it is entered only through a
    /// `pacia`-signed `mac_policy_ops` slot (`blraa x20, x17`), so its first
    /// instruction is its landing pad and the stub must leave one behind. When
    /// the compiler emitted `bti c; pacibsp` the pad is already there and the
    /// stub writes from the prologue, exactly as `ARM64.stubStart` computes.
    /// When it emitted a bare `pacibsp` there is no pad to skip, so the stub
    /// supplies one. A plain `RET` is the correct tail because `blraa` leaves
    /// LR unsigned. `bti c` is a `HINT` on a pre-`FEAT_BTI` core (T8020) or an
    /// unguarded page (`GP == 0`); on a Guarded Page (`GP == 1`, bit 50 of the
    /// stage-1 descriptor) it is the required pad, and `SCTLR_EL1.BT1` only
    /// decides whether `PACIBSP` also accepts `BTYPE == 0b11`. Returns nil for
    /// any other entry shape.
    static func launchConstraintsWords(
        entryFirst: UInt32,
        entrySecond: UInt32,
        payload: LaunchConstraintsPayload = .padSafe
    ) -> [LaunchConstraintsWord]? {
        let padded = entryFirst == ARM64.btiC && entrySecond == ARM64.pacibsp
        guard padded || entryFirst == ARM64.pacibsp else { return nil }
        // Both payloads write the same two words and differ only in where the
        // first one lands: `legacy` reproduces `ARM64.stubStart`, `padSafe`
        // always starts at the prologue so the entry word can carry the pad.
        // On a padded entry the two agree byte for byte.
        let shift: UInt64 = (payload == .padSafe || padded) ? 4 : 0
        let tail = [
            LaunchConstraintsWord(
                id: "kernel.amfi.launch-constraints.result",
                delta: shift,
                replacement: ARM64.movW0Zero,
                summary: "Return success from AMFI launch-constraint validation",
                evidence: ["function uniquely owns the Validation Category diagnostic"]
            ),
            LaunchConstraintsWord(
                id: "kernel.amfi.launch-constraints.return",
                delta: shift + 4,
                replacement: ARM64.ret,
                summary: "Return immediately after the launch-constraint result",
                evidence: ["paired entry-point stub"]
            ),
        ]
        guard payload == .padSafe, !padded else { return tail }
        let bare = "entry is a bare PACIBSP reached only through a taken address, so the stub supplies the landing pad"
        return [
            LaunchConstraintsWord(
                id: "kernel.amfi.launch-constraints.landing",
                delta: 0,
                replacement: ARM64.btiC,
                summary: "Supply the BTI landing pad the launch-constraint stub would remove",
                evidence: [bare]
            ),
        ] + tail.map { word in
            var word = word
            word.evidence.append(bare)
            return word
        }
    }

    /// The stub payload this image's profile selects, or `padSafe` when the
    /// profile registers none. A registered variant whose payload name is not
    /// one this resolver ships is refused rather than silently downgraded.
    private func launchConstraintsPayload(in image: BinaryImage) throws -> LaunchConstraintsPayload {
        let profile = KernelResolverProfileRegistry.detect(in: image)
        guard let variant = profile?.variants(for: Self.launchConstraintsVariantKey) else {
            return .padSafe
        }
        guard variant.support == .supported,
              let payload = LaunchConstraintsPayload(rawValue: variant.payload) else {
            throw PatchfinderError.unsupportedFirmwareProfile(
                resolver: Self.launchConstraintsVariantKey,
                profile: profile?.id ?? "unidentified",
                variant: variant.payload
            )
        }
        return payload
    }

    private func launchConstraintsStub(in image: BinaryImage, layout: MachOLayout) throws -> [PatchRecord] {
        let reference = try uniqueStringReference(
            "AMFI: Validation Category info",
            in: image,
            layout: layout
        )
        let entry = try functionStart(beforeOrAt: reference.adrpOffset, in: image, layout: layout)
        let payload = try launchConstraintsPayload(in: image)
        guard let words = Self.launchConstraintsWords(
            entryFirst: try image.readUInt32(at: entry),
            entrySecond: try image.readUInt32(at: entry + 4),
            payload: payload
        ) else {
            throw PatchfinderError.noCandidate("AMFI launch-constraint entry point")
        }
        return try words.map {
            try wordPatch(
                id: $0.id,
                offset: entry + $0.delta,
                replacement: $0.replacement,
                summary: $0.summary,
                evidence: $0.evidence,
                image: image
            )
        }
    }

    /// PE_i_can_has_debugger is tiny and has no stable string. Its durable
    /// fingerprint is a page load through x8 plus its optional x0 output
    /// pointer contract: CBZ x0, compute a W result, STR it through [x0], then
    /// return it. Direct-call counts rank structurally valid leaves; they are
    /// not used as a build-specific numeric threshold.
    private func debuggerStub(in image: BinaryImage, layout: MachOLayout) throws -> [PatchRecord] {
        let callCounts = directCallCounts(in: layout)
        var candidates: [(offset: UInt64, callers: Int)] = []

        image.withRawBuffer { raw in
            let imageEnd = UInt64(raw.count)
            for range in layout.executableFileRanges {
                let upper = min(range.upperBound, imageEnd)
                var offset = max(alignedStart(of: range), range.lowerBound + 4)
                guard upper >= 52 else { continue }
                let last = Int(upper - 52)
                var cursor = Int(offset)
                while cursor <= last {
                    let word0 = UInt32(littleEndian: raw.loadUnaligned(fromByteOffset: cursor, as: UInt32.self))
                    if word0 & 0x9F00_001F != 0x9000_0008 {
                        cursor += 4
                        continue
                    }
                    let previous = UInt32(littleEndian: raw.loadUnaligned(fromByteOffset: cursor - 4, as: UInt32.self))
                    let word1 = UInt32(littleEndian: raw.loadUnaligned(fromByteOffset: cursor + 4, as: UInt32.self))
                    guard ARM64.isReturn(previous) || previous == 0xD503_237F, // RET* or PACIBSP boundary
                          word1 & 0xFF00_001F == 0xB400_0000 // CBZ X0,<target>
                    else {
                        cursor += 4
                        continue
                    }

                    var hasLoad = false
                    for index in 1...8 {
                        let word = UInt32(littleEndian: raw.loadUnaligned(fromByteOffset: cursor + index * 4, as: UInt32.self))
                        if word & 0xFFC0_03E0 == 0xB940_0100 { hasLoad = true; break } // ldr wN, [x8, #imm]
                    }
                    var storesThroughOutput = false
                    if hasLoad {
                        for index in 2...10 {
                            let word = UInt32(littleEndian: raw.loadUnaligned(fromByteOffset: cursor + index * 4, as: UInt32.self))
                            if word & 0xFFC0_03E0 == 0xB900_0000 { storesThroughOutput = true; break } // str wN, [x0, #imm]
                        }
                    }
                    var returnsLocally = false
                    if storesThroughOutput {
                        for index in 2...12 {
                            let word = UInt32(littleEndian: raw.loadUnaligned(fromByteOffset: cursor + index * 4, as: UInt32.self))
                            if ARM64.isReturn(word) { returnsLocally = true; break }
                        }
                    }
                    if hasLoad, storesThroughOutput, returnsLocally {
                        offset = UInt64(cursor)
                        candidates.append((offset, callCounts[offset, default: 0]))
                    }
                    cursor += 4
                }
            }
        }

        guard let maximum = candidates.map(\.callers).max() else {
            throw PatchfinderError.noCandidate("PE_i_can_has_debugger")
        }
        let winners = candidates.filter { $0.callers == maximum }
        guard let start = winners.only?.offset else {
            throw PatchfinderError.ambiguousCandidate(
                "PE_i_can_has_debugger",
                offsets: winners.map(\.offset)
            )
        }
        return try [
            wordPatch(
                id: "kernel.debugger.result",
                offset: start,
                replacement: ARM64.movX0One,
                summary: "Report that the platform permits a debugger",
                evidence: ["unique highest-call-count ADRP x8 leaf with optional x0 output-pointer data flow"],
                image: image
            ),
            wordPatch(
                id: "kernel.debugger.return",
                offset: start + 4,
                replacement: ARM64.ret,
                summary: "Return the forced debugger result",
                evidence: ["paired leaf-function stub"],
                image: image
            ),
        ]
    }

    /// developer_mode_state is recognized by following an indirect shared
    /// pointer, checking it for nil, loading one byte, masking bit zero, and
    /// returning. Register immediates may move; the instruction relationship
    /// is what identifies the accessor.
    private func developerModeStub(in image: BinaryImage, layout: MachOLayout) throws -> [PatchRecord] {
        var hits: [UInt64] = []
        image.withRawBuffer { raw in
            let imageEnd = UInt64(raw.count)
            for range in layout.executableFileRanges {
                let upper = min(range.upperBound, imageEnd)
                guard upper > range.lowerBound, upper - range.lowerBound >= 24 else { continue }
                let last = Int(upper - 24)
                var offset = Int((range.lowerBound + 3) & ~UInt64(3))
                while offset <= last {
                    let w0 = UInt32(littleEndian: raw.loadUnaligned(fromByteOffset: offset, as: UInt32.self))
                    if w0 & 0x9F00_001F == 0x9000_0008 { // ADRP X8,<page>
                        let w1 = UInt32(littleEndian: raw.loadUnaligned(fromByteOffset: offset + 4, as: UInt32.self))
                        let w2 = UInt32(littleEndian: raw.loadUnaligned(fromByteOffset: offset + 8, as: UInt32.self))
                        let w3 = UInt32(littleEndian: raw.loadUnaligned(fromByteOffset: offset + 12, as: UInt32.self))
                        let w4 = UInt32(littleEndian: raw.loadUnaligned(fromByteOffset: offset + 16, as: UInt32.self))
                        let w5 = UInt32(littleEndian: raw.loadUnaligned(fromByteOffset: offset + 20, as: UInt32.self))
                        if w1 & 0xFFC0_03FF == 0xF940_0108, // LDR X8,[X8,#imm]
                           w2 & 0xFF00_001F == 0xB400_0008, // CBZ X8,<target>
                           w3 & 0xFFC0_03FF == 0x3940_0108, // LDRB W8,[X8,#imm]
                           w4 == 0x1200_0100,               // AND W0,W8,#1
                           ARM64.isReturn(w5) {
                            hits.append(UInt64(offset))
                        }
                    }
                    offset += 4
                }
            }
        }
        let start = try hits.uniqueCandidate("developer_mode_state")
        return try [
            wordPatch(
                id: "kernel.amfi.developer-mode.result",
                offset: start,
                replacement: ARM64.movW0One,
                summary: "Report developer mode enabled",
                evidence: ["unique shared-pointer byte accessor masked to bit zero"],
                image: image
            ),
            wordPatch(
                id: "kernel.amfi.developer-mode.return",
                offset: start + 4,
                replacement: ARM64.ret,
                summary: "Return the forced developer-mode result",
                evidence: ["paired accessor stub"],
                image: image
            ),
        ]
    }

    // MARK: - Validation and dyld policy call sites

    private func postValidationCompare(in image: BinaryImage, layout: MachOLayout) throws -> PatchRecord {
        let references = try stringReferences(
            "AMFI: code signature validation failed",
            in: image,
            layout: layout
        )
        var callees = Set<UInt64>()
        var callers = Set<UInt64>()
        for reference in references {
            let callerStart = try functionStart(
                beforeOrAt: reference.adrpOffset,
                in: image,
                layout: layout
            )
            guard callers.insert(callerStart).inserted else { continue }
            let callerEnd = try nextFunctionStart(
                after: callerStart,
                maximumDistance: 0x2000,
                in: image,
                layout: layout
            )
            var offset = callerStart
            while offset < callerEnd {
                if let target = try layout.directCallTarget(at: offset) {
                    callees.insert(target)
                }
                offset += 4
            }
        }

        var hits: [UInt64] = []
        for callee in callees where layout.executableFileRanges.contains(where: { $0.contains(callee) }) {
            let end = try nextFunctionStart(after: callee, maximumDistance: 0x200, in: image, layout: layout)
            var cursor = callee + 8
            while cursor + 4 < end {
                let compare = try image.readUInt32(at: cursor)
                let branch = try image.readUInt32(at: cursor + 4)
                // SUBS WZR,W0,#imm is the CMP W0,#imm alias; B.NE has cond=1.
                let comparesW0Immediate = compare & 0x7F00_03FF == 0x7100_001F // CMP W0,#imm
                let isBNE = branch & 0xFF00_001F == 0x5400_0001 // B.NE <target>
                let hasNearbyCall = try [cursor - 4, cursor - 8].contains {
                    try layout.directCallTarget(at: $0) != nil
                }
                if comparesW0Immediate, isBNE, hasNearbyCall { hits.append(cursor) }
                cursor += 4
            }
        }
        let uniqueHits = Array(Set(hits)).sorted()
        let site = try uniqueHits.uniqueCandidate("AMFI postValidation compare")
        // Which way the B.NE has to fall is a property of the build, not a
        // constant. Beta 4 24A5390f compares the hash type against SHA256 and
        // branches away to reject, so forcing the comparison equal keeps the
        // accept path. RC 24A435 compares against SHA1 and branches away to
        // *accept*, so the same replacement would land the patch in the
        // rejection block and refuse every binary. Decide from the fallthrough.
        let rejectsOnFallthrough = try Self.fallthroughBuildsDiagnostic(after: site + 4, in: image)
        let replacement = try Self.postValidationReplacement(
            compare: try image.readUInt32(at: site),
            rejectsOnFallthrough: rejectsOnFallthrough
        )
        let summary = rejectsOnFallthrough
            ? "Force the post-validation comparison unequal so the accept branch is taken"
            : "Make the post-validation comparison equal"
        return try wordPatch(
            id: "kernel.amfi.post-validation.compare",
            offset: site,
            replacement: replacement,
            summary: summary,
            evidence: [
                "callee of the function owning the code-signature validation diagnostic",
                "CMP W0,#imm follows a BL and is immediately consumed by B.NE",
                rejectsOnFallthrough
                    ? "fallthrough formats a diagnostic and branches to the shared reject tail"
                    : "fallthrough continues into the function body",
            ],
            image: image
        )
    }

    /// The replacement word for the post-validation compare.
    ///
    /// Which way the `B.NE` has to fall is a property of the build, not a
    /// constant. Beta 4 `24A5390f` compares the hash type against SHA256 and
    /// branches away to reject, so forcing the comparison equal keeps the accept
    /// path. RC `24A435` compares against SHA1 and branches away to *accept*, so
    /// the same replacement would land the patch inside the rejection block and
    /// refuse every binary.
    static func postValidationReplacement(
        compare: UInt32,
        rejectsOnFallthrough: Bool
    ) throws -> UInt32 {
        guard !rejectsOnFallthrough else {
            guard (compare >> 10) & 0xFFF != 0 else {
                throw PatchfinderError.noCandidate(
                    "AMFI postValidation compare with a zero immediate cannot be forced unequal"
                )
            }
            // CMP WZR,#imm: Rn becomes the zero register, so the result is -imm
            // and Z stays clear, making the following B.NE unconditional.
            return (compare & ~UInt32(0x3E0)) | (31 << 5)
        }
        return 0x6B00_001F // cmp w0, w0: Z is always set
    }

    /// True when the words immediately after a conditional branch look like a
    /// rejection block: an ADRP that materializes a diagnostic format string,
    /// followed by an unconditional branch to the shared logging tail.
    ///
    /// The accept path in this function instead continues into an authenticated
    /// vtable dispatch, which starts with a load and contains neither.
    static func fallthroughBuildsDiagnostic(
        after branch: UInt64,
        in image: BinaryImage
    ) throws -> Bool {
        var sawADRP = false
        for index in 1...6 {
            let offset = branch + UInt64(index * 4)
            guard offset + 4 <= UInt64(image.count) else { return false }
            let word = try image.readUInt32(at: offset)
            if word & 0x9F00_0000 == 0x9000_0000 { sawADRP = true }       // ADRP
            if sawADRP, word & 0xFC00_0000 == 0x1400_0000 { return true } // B
        }
        return false
    }

    private func dyldPolicyCalls(in image: BinaryImage, layout: MachOLayout) throws -> [PatchRecord] {
        let references = try allStringReferences(
            "com.apple.developer.swift-playgrounds-app.development-build",
            in: image,
            layout: layout
        )
        var candidates: [[UInt64]] = []
        for reference in references {
            let lower = reference.adrpOffset - min(reference.adrpOffset, 80)
            var pairs: [(site: UInt64, target: UInt64)] = []
            var cursor = reference.adrpOffset
            while cursor >= lower + 4 {
                cursor -= 4
                guard let target = try layout.directCallTarget(at: cursor) else { continue }
                let next = try image.readUInt32(at: cursor + 4)
                let isCompareBranch = next & 0x7E00_0000 == 0x3400_0000 // CBZ/CBNZ
                let isTestBranch = next & 0x7E00_0000 == 0x3600_0000 // TBZ/TBNZ
                if (isCompareBranch || isTestBranch), next & 0x1F == 0 {
                    pairs.append((cursor, target))
                }
            }
            guard pairs.count >= 2, pairs[0].target != pairs[1].target else { continue }
            let sites = [pairs[1].site, pairs[0].site].sorted()
            if !candidates.contains(sites) { candidates.append(sites) }
        }
        let selected = try candidates.uniqueCandidate(
            "dyld policy helper-call pair",
            offsets: { $0.flatMap { $0 } }
        )
        return try selected.enumerated().map { index, site in
            try wordPatch(
                id: "kernel.amfi.dyld-policy.\(index)",
                offset: site,
                replacement: ARM64.movW0One,
                summary: "Make dyld policy helper \(index + 1) succeed",
                evidence: [
                    "within 80 bytes of the Swift Playgrounds development entitlement xref",
                    "BL is immediately followed by a conditional test of w0 and the two helpers differ",
                ],
                image: image
            )
        }
    }

    // MARK: - Shared kernel decoding helpers

    private func uniqueStringReference(
        _ phrase: String,
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> ADRPAddReference {
        try stringReferences(phrase, in: image, layout: layout)
            .uniqueCandidate("kernel xref: \(phrase)", offsets: { $0.map(\.adrpOffset) })
    }

    /// A string can be used by several error sites. Callers decide whether
    /// multiplicity is expected; this helper only proves that the literal is
    /// unique and that at least one executable ADRP+ADD reaches it.
    private func stringReferences(
        _ phrase: String,
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> [ADRPAddReference] {
        let occurrence = try image.findAll(utf8: phrase).uniqueAnchor(phrase)
        let stringStart = image.containingCStringStart(beforeOrAt: occurrence)
        let references = try layout.adrpAddReferences(toFileOffset: stringStart)
        guard !references.isEmpty else {
            throw PatchfinderError.noCandidate("kernel xref: \(phrase)")
        }
        return references
    }

    /// Return xrefs for every copy of a literal. Kernel filesets can contain
    /// identical constants in multiple embedded images; the owning code shape,
    /// not an arbitrary first occurrence, must disambiguate them.
    private func allStringReferences(
        _ phrase: String,
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> [ADRPAddReference] {
        let occurrences = image.findAll(utf8: phrase)
        guard !occurrences.isEmpty else { throw PatchfinderError.missingAnchor(phrase) }
        let starts = Set(occurrences.map { image.containingCStringStart(beforeOrAt: $0) })
        let references = try layout.adrpAddReferences(toFileOffsets: starts)
        guard !references.isEmpty else {
            throw PatchfinderError.noCandidate("kernel xref: \(phrase)")
        }
        return references
    }

    private func functionStart(
        beforeOrAt offset: UInt64,
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> UInt64 {
        guard layout.executableFileRanges.contains(where: { $0.contains(offset) }) else {
            throw PatchfinderError.noCandidate("containing executable range")
        }
        guard let start = ARM64.functionStart(beforeOrAt: offset, in: image, layout: layout) else {
            throw PatchfinderError.noCandidate("arm64e function start before \(offset.hex)")
        }
        return start
    }

    private func nextFunctionStart(
        after start: UInt64,
        maximumDistance: UInt64,
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> UInt64 {
        ARM64.nextFunctionStart(after: start, in: image, layout: layout, limit: maximumDistance)
    }

    private func directCallCounts(in layout: MachOLayout) -> [UInt64: Int] {
        var counts: [UInt64: Int] = [:]
        layout.image.withRawBuffer { raw in
            let imageEnd = UInt64(raw.count)
            for seg in layout.executableSegments {
                let upper = min(seg.fileRange.upperBound, imageEnd)
                guard upper > seg.fileRange.lowerBound, upper >= 4 else { continue }
                let last = Int(upper - 4)
                let vmDelta = seg.virtualAddress &- seg.fileOffset
                var offset = Int((seg.fileRange.lowerBound + 3) & ~UInt64(3))
                while offset <= last {
                    let word = UInt32(littleEndian: raw.loadUnaligned(
                        fromByteOffset: offset,
                        as: UInt32.self
                    ))
                    if word & 0xFC00_0000 == 0x9400_0000,
                       let targetAddress = ARM64.directBranchTarget(
                           instruction: word,
                           at: UInt64(offset) &+ vmDelta
                       ),
                       let target = layout.fileOffset(forVirtualAddress: targetAddress)
                    {
                        counts[target, default: 0] += 1
                    }
                    offset += 4
                }
            }
        }
        return counts
    }

    private func alignedStart(of range: Range<UInt64>) -> UInt64 {
        (range.lowerBound + 3) & ~UInt64(3)
    }
}
