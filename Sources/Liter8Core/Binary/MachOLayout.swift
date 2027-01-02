import Foundation

/// The small subset of `segment_command_64` needed by a patchfinder.
/// We intentionally do not build a general Mach-O library here: the resolver
/// needs only trustworthy file-offset/virtual-address conversion and executable
/// scan ranges. More format support should be added only when a fixture needs it.
struct MachOSegment: Sendable {
    let name: String
    let virtualAddress: UInt64
    let virtualSize: UInt64
    let fileOffset: UInt64
    let fileSize: UInt64
    let initialProtection: UInt32

    var fileRange: Range<UInt64> { fileOffset..<(fileOffset + fileSize) }
    var isExecutable: Bool { initialProtection & 0x4 != 0 }
}

/// A section is the narrowest useful unit for Objective-C metadata. Keeping
/// its segment name avoids confusing identically named sections such as
/// `__TEXT,__const` and `__DATA_CONST,__const`.
struct MachOSection: Sendable {
    let segmentName: String
    let name: String
    let virtualAddress: UInt64
    let size: UInt64
    let fileOffset: UInt64

    var fileRange: Range<UInt64> { fileOffset..<(fileOffset + size) }
}

/// Address map for a thin, little-endian, 64-bit Mach-O payload.
///
/// Why this exists: ADRP encodes a displacement from the instruction's virtual
/// page, not from its location in the file. In `asr`, for example, file offset
/// `0xa98` maps to virtual address `0x100000a98`. A raw offset-only decoder can
/// accidentally work when source and target share a segment, then fail as soon
/// as a reference crosses segments. Every Mach-O resolver goes through this map.
struct MachOLayout: Sendable {
    static let magic64: UInt32 = 0xFEED_FACF
    static let segment64: UInt32 = 0x19

    let image: BinaryImage
    let segments: [MachOSegment]
    let sections: [MachOSection]
    let executableSegments: [MachOSegment]
    let executableFileRanges: [Range<UInt64>]
    private let fileLookupSegments: [MachOSegment]?
    private let vmLookupSegments: [MachOSegment]?

    init(image: BinaryImage) throws {
        guard try image.readUInt32(at: 0) == Self.magic64 else {
            throw PatchfinderError.invalidFixture("expected thin little-endian Mach-O 64 payload")
        }

        let commandCount = Int(try image.readUInt32(at: 16))
        var commandOffset: UInt64 = 32
        var parsed: [MachOSegment] = []
        var parsedSections: [MachOSection] = []

        for _ in 0..<commandCount {
            let command = try image.readUInt32(at: commandOffset)
            let commandSize = UInt64(try image.readUInt32(at: commandOffset + 4))
            guard commandSize >= 8,
                  commandOffset + commandSize <= UInt64(image.count)
            else {
                throw PatchfinderError.invalidFixture("malformed Mach-O load command")
            }

            if command == Self.segment64 {
                guard commandSize >= 72 else {
                    throw PatchfinderError.invalidFixture("short LC_SEGMENT_64 command")
                }
                let name = try Self.fixedName(in: image, at: commandOffset + 8)
                let segment = MachOSegment(
                    name: name,
                    virtualAddress: try image.readUInt64(at: commandOffset + 24),
                    virtualSize: try image.readUInt64(at: commandOffset + 32),
                    fileOffset: try image.readUInt64(at: commandOffset + 40),
                    fileSize: try image.readUInt64(at: commandOffset + 48),
                    initialProtection: try image.readUInt32(at: commandOffset + 60)
                )
                guard segment.fileOffset + segment.fileSize <= UInt64(image.count) else {
                    throw PatchfinderError.invalidFixture("segment \(name) extends past end of file")
                }
                parsed.append(segment)

                let sectionCount = Int(try image.readUInt32(at: commandOffset + 64))
                guard 72 + sectionCount * 80 <= Int(commandSize) else {
                    throw PatchfinderError.invalidFixture("section table exceeds LC_SEGMENT_64")
                }
                for index in 0..<sectionCount {
                    let sectionOffset = commandOffset + 72 + UInt64(index * 80)
                    let section = MachOSection(
                        segmentName: try Self.fixedName(in: image, at: sectionOffset + 16),
                        name: try Self.fixedName(in: image, at: sectionOffset),
                        virtualAddress: try image.readUInt64(at: sectionOffset + 32),
                        size: try image.readUInt64(at: sectionOffset + 40),
                        fileOffset: UInt64(try image.readUInt32(at: sectionOffset + 48))
                    )
                    // Zero-fill sections have virtual size but no bytes in the
                    // file. They are valid Mach-O metadata, just unusable for
                    // a static patchfinder, so retain only file-backed ranges.
                    if section.fileOffset + section.size <= UInt64(image.count) {
                        parsedSections.append(section)
                    }
                }
            }
            commandOffset += commandSize
        }

        guard !parsed.isEmpty else {
            throw PatchfinderError.invalidFixture("Mach-O contains no LC_SEGMENT_64 commands")
        }
        segments = parsed
        sections = parsedSections
        let execSegs = parsed.filter(\.isExecutable)
        executableSegments = execSegs
        executableFileRanges = execSegs.map(\.fileRange)

        let nonEmpty = parsed.filter { $0.fileSize > 0 }
        let byFile = nonEmpty.sorted { $0.fileOffset < $1.fileOffset }
        let fileDisjoint = zip(byFile, byFile.dropFirst()).allSatisfy {
            $0.0.fileOffset + $0.0.fileSize <= $0.1.fileOffset
        }
        fileLookupSegments = fileDisjoint ? byFile : nil

        let byVM = nonEmpty.sorted { $0.virtualAddress < $1.virtualAddress }
        let vmDisjoint = zip(byVM, byVM.dropFirst()).allSatisfy {
            $0.1.virtualAddress >= $0.0.virtualAddress
                && $0.0.fileSize <= $0.1.virtualAddress - $0.0.virtualAddress
        }
        vmLookupSegments = vmDisjoint ? byVM : nil
        self.image = image
    }

    /// Decode a 16-byte Mach-O name field, which is NUL-padded and carries no
    /// terminator when all 16 bytes are used.
    private static func fixedName(in image: BinaryImage, at offset: UInt64) throws -> String {
        String(decoding: try image.bytes(at: offset, count: 16).prefix { $0 != 0 }, as: UTF8.self)
    }

    /// Every instruction-aligned file offset in executable code that still has
    /// `window` bytes left inside its own range, in file order.
    ///
    /// Ranges shorter than the window are dropped first, because the upper
    /// bound would otherwise underflow.
    func executableOffsets(window: UInt64) -> some Sequence<UInt64> {
        executableFileRanges.lazy
            .filter { $0.upperBound - $0.lowerBound >= window }
            .flatMap { range in
                stride(from: (range.lowerBound + 3) & ~UInt64(3), through: range.upperBound - window, by: 4)
            }
    }

    func virtualAddress(forFileOffset offset: UInt64) -> UInt64? {
        if let sorted = fileLookupSegments {
            var low = 0
            var high = sorted.count
            while low < high {
                let mid = (low + high) / 2
                let seg = sorted[mid]
                if offset < seg.fileOffset {
                    high = mid
                } else if offset >= seg.fileOffset + seg.fileSize {
                    low = mid + 1
                } else {
                    return seg.virtualAddress + (offset - seg.fileOffset)
                }
            }
            return nil
        }
        guard let segment = segments.first(where: { $0.fileRange.contains(offset) }) else {
            return nil
        }
        return segment.virtualAddress + (offset - segment.fileOffset)
    }

    func fileOffset(forVirtualAddress address: UInt64) -> UInt64? {
        if let sorted = vmLookupSegments {
            var low = 0
            var high = sorted.count
            while low < high {
                let mid = (low + high) / 2
                let seg = sorted[mid]
                if address < seg.virtualAddress {
                    high = mid
                } else if address - seg.virtualAddress >= seg.fileSize {
                    low = mid + 1
                } else {
                    return seg.fileOffset + (address - seg.virtualAddress)
                }
            }
            return nil
        }
        guard let segment = segments.first(where: {
            address >= $0.virtualAddress && address < $0.virtualAddress + $0.fileSize
        }) else { return nil }
        return segment.fileOffset + (address - segment.virtualAddress)
    }

    func section(segment: String? = nil, named name: String) -> MachOSection? {
        sections.first { section in
            section.name == name && (segment == nil || section.segmentName == segment)
        }
    }

    /// Resolve code references to a concrete byte location using Mach-O virtual
    /// addresses while returning file offsets suitable for patch records.
    func adrpAddReferences(toFileOffset targetOffset: UInt64) throws -> [ADRPAddReference] {
        guard let targetAddress = virtualAddress(forFileOffset: targetOffset) else {
            throw PatchfinderError.invalidFixture(
                "target file offset \(targetOffset.hex) is outside mapped segments"
            )
        }
        return ARM64.adrpAddReferences(
            in: image,
            toTargets: [targetAddress],
            mappedRanges: executableSegments.map {
                (fileRange: $0.fileRange, vmDelta: $0.virtualAddress &- $0.fileOffset)
            }
        )
    }

    /// Resolve code references to any of several byte locations in one pass.
    func adrpAddReferences(toFileOffsets targetOffsets: Set<UInt64>) throws -> [ADRPAddReference] {
        guard !targetOffsets.isEmpty else { return [] }
        var targets: [UInt64] = []
        targets.reserveCapacity(targetOffsets.count)
        for targetOffset in targetOffsets {
            guard let targetAddress = virtualAddress(forFileOffset: targetOffset) else {
                throw PatchfinderError.invalidFixture(
                    "target file offset \(targetOffset.hex) is outside mapped segments"
                )
            }
            targets.append(targetAddress)
        }
        return ARM64.adrpAddReferences(
            in: image,
            toTargets: targets,
            mappedRanges: executableSegments.map {
                (fileRange: $0.fileRange, vmDelta: $0.virtualAddress &- $0.fileOffset)
            }
        )
    }

    /// The only ADRP+ADD reference to a byte location.
    func uniqueReference(
        toFileOffset offset: UInt64,
        describedAs description: String
    ) throws -> ADRPAddReference {
        try adrpAddReferences(toFileOffset: offset)
            .uniqueCandidate(description, offsets: { $0.map(\.adrpOffset) })
    }

    /// The only occurrence of a literal. Pass `nulTerminated: false` when the
    /// text is just the start of a longer string.
    func uniqueLiteral(_ literal: String, nulTerminated: Bool = true) throws -> UInt64 {
        try image.findAll(utf8: literal, nulTerminated: nulTerminated).uniqueAnchor(literal)
    }

    /// File offset a BL at `offset` calls, or nil when the word is not a BL or
    /// its target is unmapped.
    func directCallTarget(at offset: UInt64) throws -> UInt64? {
        guard let sourceAddress = virtualAddress(forFileOffset: offset),
              let targetAddress = ARM64.branchLinkTarget(
                instruction: try image.readUInt32(at: offset),
                at: sourceAddress
              )
        else { return nil }
        return fileOffset(forVirtualAddress: targetAddress)
    }

    /// Every BL in executable code whose target is `targetOffset`, compared as
    /// virtual addresses. `window` is how many bytes from the BL must stay
    /// inside its range, for callers that also read the words after it.
    func directCallers(toFileOffset targetOffset: UInt64, window: UInt64 = 4) throws -> [UInt64] {
        guard let targetAddress = virtualAddress(forFileOffset: targetOffset) else {
            throw PatchfinderError.invalidFixture(
                "call target file offset \(targetOffset.hex) is outside mapped segments"
            )
        }
        var callers: [UInt64] = []
        image.withRawBuffer { raw in
            let imageEnd = UInt64(raw.count)
            for seg in executableSegments {
                let range = seg.fileRange
                let upper = min(range.upperBound, imageEnd)
                guard upper > range.lowerBound,
                      upper - range.lowerBound >= window,
                      upper >= 4
                else { continue }
                let last = min(upper - window, upper - 4)
                let vmDelta = seg.virtualAddress &- seg.fileOffset
                var offset = (range.lowerBound + 3) & ~UInt64(3)
                while offset <= last {
                    let word = UInt32(littleEndian: raw.loadUnaligned(
                        fromByteOffset: Int(offset),
                        as: UInt32.self
                    ))
                    if word & 0xFC00_0000 == 0x9400_0000,
                       ARM64.directBranchTarget(instruction: word, at: offset &+ vmDelta) == targetAddress
                    {
                        callers.append(offset)
                    }
                    offset += 4
                }
            }
        }
        return callers
    }
}
