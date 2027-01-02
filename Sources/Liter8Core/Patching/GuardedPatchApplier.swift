import Foundation

public enum PatchDisposition: String, Codable, Sendable {
    case applied
    case alreadyApplied
}

public struct PatchApplicationResult: Sendable {
    public let data: Data
    public let dispositions: [String: PatchDisposition]
}

public enum GuardedPatchApplier {
    /// Apply a resolved plan to an in-memory copy.
    ///
    /// There are only three acceptable states for each range:
    ///
    /// - original bytes: apply the replacement;
    /// - replacement bytes: record that it was already applied;
    /// - anything else: abort the whole plan.
    ///
    /// The second pass performs writes only after every range passes, so patch
    /// number ten cannot leave patches one through nine partially installed.
    public static func apply(
        _ records: [PatchRecord],
        to image: BinaryImage
    ) throws -> PatchApplicationResult {
        let sorted = records.sorted { $0.offset < $1.offset }

        // Preflight the complete plan before changing a byte. A failure in the
        // final record must leave callers with no partially patched artifact.
        for record in sorted {
            guard !record.originalBytes.isEmpty else {
                throw PatchfinderError.invalidPatch(id: record.id, reason: "empty byte range")
            }
            guard record.originalBytes.count == record.replacementBytes.count else {
                throw PatchfinderError.invalidPatch(
                    id: record.id,
                    reason: "original and replacement lengths differ"
                )
            }
        }

        for pair in zip(sorted, sorted.dropFirst()) {
            guard pair.0.offset + UInt64(pair.0.replacementBytes.count) <= pair.1.offset else {
                throw PatchfinderError.overlappingPatches(offset: pair.1.offset)
            }
        }

        var dispositions: [String: PatchDisposition] = [:]
        dispositions.reserveCapacity(sorted.count)
        let imageSize = UInt64(image.count)
        try image.withRawBuffer { raw in
            guard let base = raw.baseAddress else {
                if let first = sorted.first {
                    throw PatchfinderError.outOfBounds(offset: first.offset, length: first.originalBytes.count)
                }
                return
            }
            for record in sorted {
                let len = record.originalBytes.count
                guard record.offset <= imageSize, UInt64(len) <= imageSize - record.offset else {
                    throw PatchfinderError.outOfBounds(offset: record.offset, length: len)
                }
                let start = Int(record.offset)
                let slice = UnsafeRawBufferPointer(start: base.advanced(by: start), count: len)
                let matchesOriginal = record.originalBytes.withUnsafeBytes { expected in
                    expected.count == len && memcmp(slice.baseAddress, expected.baseAddress, len) == 0
                }
                if matchesOriginal {
                    dispositions[record.id] = .applied
                    continue
                }
                let matchesReplacement = record.replacementBytes.withUnsafeBytes { expected in
                    expected.count == len && memcmp(slice.baseAddress, expected.baseAddress, len) == 0
                }
                if matchesReplacement {
                    dispositions[record.id] = .alreadyApplied
                    continue
                }
                throw PatchfinderError.preimageMismatch(
                    id: record.id,
                    offset: record.offset,
                    expected: record.originalBytes,
                    found: try image.bytes(at: record.offset, count: len)
                )
            }
        }

        var output = image.data
        let hasWrites = sorted.contains { dispositions[$0.id] == .applied }
        if hasWrites {
            output.withUnsafeMutableBytes { raw in
                guard let base = raw.baseAddress else { return }
                for record in sorted where dispositions[record.id] == .applied {
                    let len = record.replacementBytes.count
                    record.replacementBytes.withUnsafeBytes { src in
                        if let srcBase = src.baseAddress {
                            memcpy(base.advanced(by: Int(record.offset)), srcBase, len)
                        }
                    }
                }
            }
        }
        return PatchApplicationResult(data: output, dispositions: dispositions)
    }
}
