import Foundation

/// A relocation-tolerant ARM64 instruction signature.
///
/// `values[index]` is already masked, so a word matches when:
///
///     inputWord & masks[index] == values[index]
///
/// The hexadecimal entries in `masks` are bit-selection fields, not ARM64
/// instructions: 1 means "compare this bit" and 0 means "ignore this bit."
///
/// Masks remove only fields that the kernelcache linker must rewrite: branch
/// displacements, ADRP page deltas and literal-load offsets. Register choices,
/// opcodes, constants, stack layout and local data flow remain significant.
/// This is the same conservative signature model used by `sigmatch.py` and
/// vphone; it is not a wildcard byte search.
struct MaskedInstructionPattern: Sendable {
    let name: String
    let values: [UInt32]
    let masks: [UInt32]
    /// Highest-specificity word checked first during full-text scans so
    /// relaxed leading words (`ADRP`, `B`, `ignored`) do not trigger inner loops.
    private let anchorIndex: Int
    private let anchorMask: UInt32
    private let anchorValue: UInt32

    init(name: String, values: [UInt32], masks: [UInt32]) {
        precondition(!values.isEmpty && values.count == masks.count)
        self.name = name
        self.values = values
        self.masks = masks
        var bestIndex = 0
        var bestBits = masks[0].nonzeroBitCount
        for index in 1..<masks.count {
            let bits = masks[index].nonzeroBitCount
            if bits > bestBits {
                bestBits = bits
                bestIndex = index
            }
        }
        self.anchorIndex = bestIndex
        self.anchorMask = masks[bestIndex]
        self.anchorValue = values[bestIndex]
    }

    /// Build a signature from instructions captured in a known-good reference
    /// build. The reference offset is intentionally not retained: the shipped
    /// resolver knows code shape, not where either firmware happened to place
    /// that code.
    ///
    /// `allowDataLayoutDrift` additionally masks the immediate of unsigned
    /// load/store instructions. Kernel C++ objects move fields between builds,
    /// while the base register, destination register, width and operation stay
    /// stable. No other arithmetic or register fields are relaxed.
    ///
    /// `relaxations` replaces the computed mask at specific indices, for words
    /// whose constant is neither a relocation field nor covered by a rule:
    /// debug panic codes Apple bumps between builds are the one case so far.
    /// Each entry must be no looser than the word's opcode and register
    /// fields demand.
    init(
        name: String,
        referenceWords: [UInt32],
        allowDataLayoutDrift: Bool = false,
        ignoring ignored: Set<Int> = [],
        relaxations: [Int: UInt32] = [:]
    ) {
        precondition(ignored.allSatisfy(referenceWords.indices.contains))
        precondition(relaxations.keys.allSatisfy(referenceWords.indices.contains))
        var masks = referenceWords.indices.map {
            ignored.contains($0) ? 0 : Self.mask(
                for: referenceWords[$0],
                allowDataLayoutDrift: allowDataLayoutDrift
            )
        }
        for (index, mask) in relaxations { masks[index] = mask }
        self.init(
            name: name,
            values: zip(referenceWords, masks).map { $0 & $1 },
            masks: masks
        )
    }

    func matches(in image: BinaryImage, at offset: UInt64) throws -> Bool {
        for index in values.indices {
            let word = try image.readUInt32(at: offset + UInt64(index * 4))
            if word & masks[index] != values[index] { return false }
        }
        return true
    }

    @inline(__always)
    private func matchesRaw(_ raw: UnsafeRawBufferPointer, at baseOffset: Int) -> Bool {
        let anchorWord = UInt32(littleEndian: raw.loadUnaligned(
            fromByteOffset: baseOffset + anchorIndex * 4,
            as: UInt32.self
        ))
        if anchorWord & anchorMask != anchorValue { return false }
        for index in 0..<values.count where index != anchorIndex {
            let word = UInt32(littleEndian: raw.loadUnaligned(
                fromByteOffset: baseOffset + index * 4,
                as: UInt32.self
            ))
            if word & masks[index] != values[index] { return false }
        }
        return true
    }

    /// Every matching offset in executable code, in file order.
    ///
    /// `limit` stops the scan once that many hits are found. A caller that
    /// needs the complete list, as an ambiguity error does, must not pass it.
    func allMatches(
        in image: BinaryImage,
        layout: MachOLayout,
        limit: Int = .max
    ) throws -> [UInt64] {
        guard limit > 0 else { return [] }
        let byteCount = UInt64(values.count * 4)
        var hits: [UInt64] = []
        image.withRawBuffer { raw in
            let imageEnd = UInt64(raw.count)
            outer: for range in layout.executableFileRanges {
                let upper = min(range.upperBound, imageEnd)
                guard upper > range.lowerBound, upper - range.lowerBound >= byteCount else {
                    continue
                }
                let last = Int(upper - byteCount)
                var offset = Int((range.lowerBound + 3) & ~UInt64(3))
                while offset <= last {
                    if matchesRaw(raw, at: offset) {
                        hits.append(UInt64(offset))
                        if hits.count >= limit { break outer }
                    }
                    offset += 4
                }
            }
        }
        return hits
    }

    /// Match several patterns across executable code in one raw-buffer pass,
    /// returning each pattern's exact file-order hits at the matching index.
    static func allMatches(
        for patterns: [MaskedInstructionPattern],
        in image: BinaryImage,
        layout: MachOLayout
    ) -> [[UInt64]] {
        var results = Array(repeating: [UInt64](), count: patterns.count)
        guard !patterns.isEmpty else { return results }

        var exactBuckets: [UInt32: [Int]] = [:]
        var nonExact: [Int] = []
        var minWordCount = Int.max
        for (index, pattern) in patterns.enumerated() {
            if pattern.values.count < minWordCount { minWordCount = pattern.values.count }
            if pattern.masks[0] == 0xFFFF_FFFF {
                exactBuckets[pattern.values[0], default: []].append(index)
            } else {
                nonExact.append(index)
            }
        }
        let minByteCount = UInt64(minWordCount * 4)
        let hasSingleExact = exactBuckets.count == 1
        let singleExactWord = hasSingleExact ? exactBuckets.keys.first! : 0
        let singleExactIndices = hasSingleExact ? exactBuckets.values.first! : []

        image.withRawBuffer { raw in
            let imageEnd = UInt64(raw.count)
            for range in layout.executableFileRanges {
                let upper = min(range.upperBound, imageEnd)
                guard upper > range.lowerBound, upper - range.lowerBound >= minByteCount else {
                    continue
                }
                let upperInt = Int(upper)
                let lastStart = Int(upper - minByteCount)
                var offset = Int((range.lowerBound + 3) & ~UInt64(3))
                while offset <= lastStart {
                    let word0 = UInt32(littleEndian: raw.loadUnaligned(
                        fromByteOffset: offset,
                        as: UInt32.self
                    ))
                    let bucket: [Int]?
                    if hasSingleExact {
                        bucket = (word0 == singleExactWord) ? singleExactIndices : nil
                    } else if !exactBuckets.isEmpty {
                        bucket = exactBuckets[word0]
                    } else {
                        bucket = nil
                    }
                    if let bucket {
                        for patIdx in bucket {
                            let pat = patterns[patIdx]
                            if offset + pat.values.count * 4 <= upperInt, pat.matchesRaw(raw, at: offset) {
                                results[patIdx].append(UInt64(offset))
                            }
                        }
                    }
                    if !nonExact.isEmpty {
                        for patIdx in nonExact {
                            let pat = patterns[patIdx]
                            if offset + pat.values.count * 4 <= upperInt, pat.matchesRaw(raw, at: offset) {
                                results[patIdx].append(UInt64(offset))
                            }
                        }
                    }
                    offset += 4
                }
            }
        }
        return results
    }

    func uniqueMatch(in image: BinaryImage, layout: MachOLayout) throws -> UInt64 {
        try allMatches(in: image, layout: layout).uniqueCandidate(name)
    }

    /// The first offset where the complete recorded shape occurs, or nil.
    ///
    /// `uniqueMatch` treats zero hits as an error, because a resolver must never
    /// turn a missing anchor into a guess. Verifying a recorded *absence* is the
    /// one caller for which zero hits is the answer, not the failure.
    func firstMatch(in image: BinaryImage, layout: MachOLayout) throws -> UInt64? {
        try allMatches(in: image, layout: layout, limit: 1).first
    }

    /// Count matching instructions without imposing a pass/fail threshold.
    /// This is used only after exact neighboring functions have bounded a
    /// drifted function to a small ordered window.
    func matchingWordCount(in image: BinaryImage, at offset: UInt64) throws -> Int {
        var count = 0
        for index in values.indices {
            let word = try image.readUInt32(at: offset + UInt64(index * 4))
            if word & masks[index] == values[index] { count += 1 }
        }
        return count
    }

    private static func mask(for word: UInt32, allowDataLayoutDrift: Bool) -> UInt32 {
        // B / BL: preserve the opcode, ignore the relinked destination.
        if word & 0xFC00_0000 == 0x1400_0000 || word & 0xFC00_0000 == 0x9400_0000 {
            return 0xFC00_0000
        }
        // B.cond: preserve the condition code.
        if word & 0xFF00_0010 == 0x5400_0000 { return 0xFF00_001F }
        // CBZ / CBNZ: preserve width, sense, and tested register.
        if word & 0x7E00_0000 == 0x3400_0000 { return 0xFF00_001F }
        // TBZ / TBNZ: also preserve the tested bit number.
        if word & 0x7E00_0000 == 0x3600_0000 { return 0xFFF8_001F }
        // ADRP: preserve the destination register and opcode.
        if word & 0x9F00_0000 == 0x9000_0000 { return 0x9F00_001F }
        // Literal LDR: preserve its operation and destination register.
        if word & 0x3B00_0000 == 0x1800_0000 { return 0xFF00_001F }
        // Unsigned-offset LDR/STR: preserve operation, width and registers;
        // only the C/C++ object-field displacement is allowed to move.
        if allowDataLayoutDrift && word & 0x3B00_0000 == 0x3900_0000 {
            return 0xFFC0_03FF
        }
        // ADD (immediate, 64-bit, LSL #0): the second half of an ADRP+ADD pair
        // forming a global's address. The ADRP page is already relaxed above,
        // but the in-page offset moves with it, so pinning it pins an address
        // rather than a code shape. iOS 27 RC moved current_thread_ro's global
        // from page 0xbc3000+0x1f0 to 0xbcb000+0xd0 without changing a single
        // instruction otherwise. Registers, width and opcode stay significant.
        if allowDataLayoutDrift && word & 0xFF80_0000 == 0x9100_0000 {
            return 0xFFC0_03FF
        }
        return 0xFFFF_FFFF
    }
}

extension Collection {
    /// The sole element, or nil when there are none or several.
    var only: Element? { count == 1 ? first : nil }

    /// The sole candidate for a patch site. Refuses an empty result, and
    /// refuses several while naming every location in `offsets`.
    func uniqueCandidate(_ name: String, offsets: ([Element]) -> [UInt64]) throws -> Element {
        guard let candidate = only else {
            if isEmpty { throw PatchfinderError.noCandidate(name) }
            throw PatchfinderError.ambiguousCandidate(name, offsets: offsets(Array(self)))
        }
        return candidate
    }

    /// The sole occurrence of an anchor. Refuses a missing or repeated one.
    func uniqueAnchor(_ name: String) throws -> Element {
        guard let anchor = only else {
            if isEmpty { throw PatchfinderError.missingAnchor(name) }
            throw PatchfinderError.ambiguousAnchor(name, count: count)
        }
        return anchor
    }
}

extension Collection where Element == UInt64 {
    /// `uniqueCandidate` for results that are already file offsets.
    func uniqueCandidate(_ name: String) throws -> UInt64 {
        try uniqueCandidate(name, offsets: { $0 })
    }
}
