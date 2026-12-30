import Foundation

/// Resolves every AppleCredentialManager entry point the selected family
/// records for the normal boot kernel plan. Every resolved function becomes
/// `mov w0, #0; ret`, two guarded patch records each, so a family of twenty-six
/// methods yields 52 records and a family that records one method absent yields
/// 50. Families record absent methods explicitly; nothing here assumes a count.
///
/// There are deliberately three resolution paths:
///
/// 1. Bodies that retain a unique relocation-masked instruction shape.
/// 2. Bodies that changed enough that exact matching would be dishonest. Their
///    real function entries are ranked inside the interval established by the
///    exact functions immediately around them.
/// 3. A method the build's class does not contain at all. That is a measured
///    property of the build, so it is recorded per family and re-proved against
///    the image below, never assumed from a shorter table.
///
/// The known beta-4 offsets live only in the fixture. Nothing below can fall
/// back to one of those offsets when semantic resolution fails.
public struct KernelCredentialManagerResolver: Sendable {
    public static let name = "kernel-credential-manager"
    public init() {}

    public func resolve(in image: BinaryImage) throws -> [PatchRecord] {
        guard let profile = KernelResolverProfileRegistry.detect(in: image) else {
            throw PatchfinderError.unsupportedFirmwareProfile(
                resolver: Self.name,
                profile: "unidentified",
                variant: "none"
            )
        }
        guard let selected = profile.variants(for: Self.name) else {
            throw PatchfinderError.unsupportedFirmwareProfile(
                resolver: Self.name,
                profile: profile.id,
                variant: "unregistered"
            )
        }
        guard selected.support == .supported,
              let signatures = KernelCredentialManagerSignatures.variant(named: selected.signature),
              let payload = KernelCredentialManagerPayloads.payload(named: selected.payload)
        else {
            throw PatchfinderError.unsupportedFirmwareProfile(
                resolver: Self.name,
                profile: profile.id,
                variant: selected.signature
            )
        }

        let layout = try MachOLayout(image: image)
        let functions = signatures.functions
        var resolved: [Int: UInt64] = [:]

        // A recorded absence is usable only once the image agrees on both axes:
        // the recorded reference body matches nowhere, and the method's own name
        // occurs nowhere. The name matters because matching is deliberately
        // stricter than presence (32 exact words here, 23-of-32 similarity for a
        // scored entry), so a body that drifted by one fixed word - a frame size
        // is enough - would pass a shape-only absence check while the method is
        // still live. Testing both axes removes that fail-open direction.
        //
        // What this proves, exactly: the recorded shape is not present and the
        // recorded name is not present. It does not prove the class lacks the
        // method - a method that was BOTH renamed and reshaped is invisible to
        // both axes - so a contradicting name is refused and a clean pair is
        // still a claim about this recording, not a proof of absence.
        try verifyAbsences(signatures, in: image, layout: layout)

        // Resolve the strict signatures in one executable pass. Besides being
        // independently useful evidence, they become the ordering rails for the
        // four bodies whose internal implementation drifted.
        let strictIndices = functions.indices.filter { !functions[$0].needsScoring }
        let strictHits = MaskedInstructionPattern.allMatches(
            for: strictIndices.map { functions[$0].pattern },
            in: image,
            layout: layout
        )
        for (pos, index) in strictIndices.enumerated() {
            resolved[index] = try strictHits[pos].uniqueCandidate(functions[index].pattern.name)
        }

        for (index, descriptor) in functions.enumerated() where descriptor.needsScoring {
            let previous = resolved[index - 1]
            let next = resolved[index + 1]
            resolved[index] = try scoredFunctionEntry(
                descriptor: descriptor,
                after: previous,
                before: next,
                image: image,
                layout: layout
            )
        }

        let ordered = try functions.indices.map { index -> UInt64 in
            guard let offset = resolved[index] else {
                throw PatchfinderError.noCandidate(functions[index].name)
            }
            return offset
        }
        guard zip(ordered, ordered.dropFirst()).allSatisfy({ $0.0 < $0.1 }) else {
            throw PatchfinderError.invalidFixture(
                "AppleCredentialManager functions did not resolve in reference order"
            )
        }

        var patches: [PatchRecord] = []
        for (descriptor, entry) in zip(functions, ordered) {
            let method = descriptor.needsScoring
                ? "neighbor-bounded 32-word similarity"
                : "unique relocation-masked function body"
            // Ten of these methods have no direct branch reference at all on RC
            // 24A435 and are reached only through a taken address, so the stub
            // starts after any BTI C landing pad rather than on top of it.
            let start = ARM64.stubStart(atEntry: entry, in: image)
            patches.append(try wordPatch(
                id: "kernel.credential-manager.\(descriptor.id).result",
                offset: start,
                replacement: payload.result,
                summary: "Return success from \(descriptor.name)",
                evidence: [method, "genuine PACIBSP or BTI C function entry"],
                image: image
            ))
            patches.append(try wordPatch(
                id: "kernel.credential-manager.\(descriptor.id).return",
                offset: start + 4,
                replacement: payload.returnInstruction,
                summary: "Return the forced AppleCredentialManager result",
                evidence: ["paired entry-point stub"],
                image: image
            ))
        }
        return patches
    }

    private func verifyAbsences(
        _ signatures: KernelCredentialManagerSignatureVariant,
        in image: BinaryImage,
        layout: MachOLayout
    ) throws {
        var absentRefs: [(name: String, pattern: MaskedInstructionPattern)] = []
        for name in signatures.absent {
            guard !signatures.functions.contains(where: { $0.name == name }) else {
                // Unreachable from a shipped family: no recorded variant lists a
                // name in both arrays. Kept because the tables are hand-written.
                throw PatchfinderError.invalidFixture(
                    "\(name) is recorded both present and absent for \(signatures.id)"
                )
            }
            guard let reference = KernelCredentialManagerSignatures.referenceShape(of: name) else {
                // Unreachable from a shipped family: release24A435V1 records all
                // twenty-six methods, so every recorded absent name has a shape.
                throw PatchfinderError.invalidFixture(
                    "no recorded reference shape to verify absent method \(name)"
                )
            }
            absentRefs.append((name, reference.pattern))
        }
        guard !absentRefs.isEmpty else { return }
        let hitLists = MaskedInstructionPattern.allMatches(
            for: absentRefs.map(\.pattern),
            in: image,
            layout: layout
        )
        for (index, entry) in absentRefs.enumerated() {
            if let hit = hitLists[index].first {
                throw PatchfinderError.invalidPatch(
                    id: Self.name,
                    reason: "\(entry.name) is recorded absent for \(signatures.id)"
                        + " but its shape matches at \(hit.hex)"
                )
            }
            if let hit = image.firstOffset(utf8: entry.name) {
                throw PatchfinderError.invalidPatch(
                    id: Self.name,
                    reason: "\(entry.name) is recorded absent for \(signatures.id)"
                        + " but its name occurs at \(hit.hex)"
                )
            }
        }
    }

    /// Rank genuine arm64e function entries in a semantically bounded window.
    /// A candidate must match at least 23 of 32 masked words, and it must lead
    /// the runner-up by at least five words. These integer rules reproduce the
    /// reviewed beta-4 evidence without fragile floating-point percentages.
    private func scoredFunctionEntry(
        descriptor: KernelFunctionSignatureDescriptor,
        after lowerNeighbor: UInt64?,
        before upperNeighbor: UInt64?,
        image: BinaryImage,
        layout: MachOLayout
    ) throws -> UInt64 {
        guard let lowerNeighbor else {
            throw PatchfinderError.noCandidate("lower neighbor for \(descriptor.name)")
        }
        let values = descriptor.pattern.values
        let masks = descriptor.pattern.masks
        let signatureBytes = UInt64(values.count * 4)
        var scores: [(matches: Int, offset: UInt64)] = []

        image.withRawBuffer { raw in
            let imageEnd = UInt64(raw.count)
            for range in layout.executableFileRanges {
                let lower = max(range.lowerBound, lowerNeighbor + 4)
                let upper = min(min(range.upperBound, imageEnd), upperNeighbor ?? range.upperBound)
                guard upper > lower, upper - lower >= signatureBytes else { continue }

                let last = Int(upper - signatureBytes)
                var offset = Int((lower + 3) & ~UInt64(3))
                while offset <= last {
                    let first = UInt32(littleEndian: raw.loadUnaligned(
                        fromByteOffset: offset,
                        as: UInt32.self
                    ))
                    // PACIBSP is the normal arm64e entry. One ACM leaf begins with
                    // BTI C instead, so both are accepted and everything else is
                    // excluded before the more expensive 32-word comparison.
                    if first == 0xD503_237F || first == 0xD503_245F { // PACIBSP or BTI C
                        var count = 0
                        for index in 0..<values.count {
                            let word = UInt32(littleEndian: raw.loadUnaligned(
                                fromByteOffset: offset + index * 4,
                                as: UInt32.self
                            ))
                            if word & masks[index] == values[index] { count += 1 }
                        }
                        scores.append((count, UInt64(offset)))
                    }
                    offset += 4
                }
            }
        }

        scores.sort {
            $0.matches == $1.matches ? $0.offset < $1.offset : $0.matches > $1.matches
        }
        guard let best = scores.first, best.matches >= 23 else {
            throw PatchfinderError.noCandidate(
                "\(descriptor.name) similarity entry (best \(scores.first?.matches ?? 0)/32)"
            )
        }
        if scores.count > 1, best.matches - scores[1].matches < 5 {
            throw PatchfinderError.ambiguousCandidate(
                "\(descriptor.name) similarity entry",
                offsets: Array(scores.prefix(5).map(\.offset))
            )
        }
        return best.offset
    }
}
