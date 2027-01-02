import Foundation

/// A contiguous virtual-to-file mapping entry from a `dyld_shared_cache` subcache header.
public struct DyldCacheMapping: Sendable, Equatable {
    public let address: UInt64
    public let size: UInt64
    public let fileOffset: UInt64
    public let maxProtection: UInt32
    public let initialProtection: UInt32

    public var virtualRange: Range<UInt64> { address..<(address + size) }
    public var fileRange: Range<UInt64> { fileOffset..<(fileOffset + size) }

    /// `VM_PROT_READ (1) | VM_PROT_EXECUTE (4)` identifies executable RX slices
    /// that host Mach-O dylib headers and `__TEXT` sections in a subcache.
    public var isReadExecute: Bool { (initialProtection & 5) == 5 }
}

/// A Mach-O section belonging to an embedded dylib discovered inside a subcache.
///
/// Why `fileOffset` is optional: a dylib whose Mach-O header sits in `.01`
/// carries `LC_SEGMENT_64` entries for `__DATA`, `__DATA_CONST`, and
/// `__LINKEDIT` whose virtual addresses live in sibling subcaches (such as
/// `.77.dylddata` or `.79.dyldlinkedit`). Converting `section.addr` through
/// this subcache's mapping table yields a file offset only for sections
/// actually backed by this subcache.
public struct DyldCacheSection: Sendable, Equatable {
    public let segmentName: String
    public let name: String
    public let virtualAddress: UInt64
    public let size: UInt64
    public let fileOffset: UInt64?

    public var fileRange: Range<UInt64>? {
        fileOffset.map { $0..<($0 + size) }
    }
}

/// An embedded `MH_DYLIB` image discovered by walking RX mappings in a subcache.
public struct DyldCacheDylib: Sendable, Equatable {
    public let installName: String
    public let headerFileOffset: UInt64
    public let sections: [DyldCacheSection]

    public func section(segment: String, named name: String) -> DyldCacheSection? {
        sections.first { $0.segmentName == segment && $0.name == name }
    }
}

/// Parsed SHA-256 ad-hoc `CS_CodeDirectory` metadata from an embedded `CS_SuperBlob`.
public struct DyldCacheCodeDirectory: Sendable, Equatable {
    public let superBlobOffset: UInt64
    public let codeDirectoryOffset: UInt64
    public let flags: UInt32
    public let nSpecialSlots: UInt32
    public let nCodeSlots: UInt32
    public let codeLimit: UInt64
    public let hashSize: UInt8
    public let hashType: UInt8
    public let pageSizeLog2: UInt8
    public let pageSize: UInt64
    public let hashTableFileOffset: UInt64

    /// File offset of the 32-byte SHA-256 slot for 16 KiB code page `index`.
    public func codeSlotOffset(forPage index: Int) throws -> UInt64 {
        guard index >= 0, UInt32(index) < nCodeSlots else {
            throw PatchfinderError.outOfBounds(
                offset: hashTableFileOffset,
                length: index
            )
        }
        return hashTableFileOffset + UInt64(index) * UInt64(hashSize)
    }
}

/// Structural layout of an `arm64e` `dyld_shared_cache` subcache file.
///
/// Why this exists alongside `MachOLayout`: split subcaches embed multiple
/// `MH_DYLIB` images inside shared RX mappings where `section.fileoff` does not
/// directly index the subcache file, and they are sealed by an ad-hoc
/// big-endian `CS_SuperBlob` / `CS_CodeDirectory` at `codeSignatureOffset`.
/// Resolving sections via VM-to-file mappings and updating the exact touched
/// 16 KiB page-hash slots keeps every patch semantically grounded and
/// code-signature valid.
public struct DyldSharedCacheLayout: Sendable {
    private static let expectedMagic = Data("dyld_v1  arm64e\0".utf8)
    private static let headerMinimumSize = 0x38
    private static let mappingEntrySize: UInt64 = 32
    private static let maximumMappingCount: UInt32 = 4096
    private static let subcachePageStride: UInt64 = 0x1000

    private static let machMagic64: UInt32 = 0xFEED_FACF
    private static let cpuTypeARM64: UInt32 = 0x0100_000C
    private static let mhDylib: UInt32 = 6
    private static let lcIDDylib: UInt32 = 0x0D
    private static let lcSegment64: UInt32 = 0x19

    private static let csMagicEmbeddedSignature: UInt32 = 0xFADE_0CC0
    private static let csMagicCodeDirectory: UInt32 = 0xFADE_0C02
    private static let csSlotCodeDirectory: UInt32 = 0
    private static let csAdhocFlag: UInt32 = 0x2
    private static let csHashTypeSHA256: UInt8 = 2
    private static let csHashSizeSHA256: UInt8 = 32
    private static let csPageSizeLog2_16K: UInt8 = 14
    private static let csCodeDirectoryMinSize: UInt64 = 44

    public let image: BinaryImage
    public let mappings: [DyldCacheMapping]
    public let codeSignatureOffset: UInt64
    public let codeSignatureSize: UInt64
    public let codeDirectory: DyldCacheCodeDirectory
    public let dylibs: [DyldCacheDylib]

    public init(image: BinaryImage) throws {
        guard image.count >= Self.headerMinimumSize else {
            throw PatchfinderError.invalidFixture("dyld_shared_cache header truncated")
        }
        guard try image.bytes(at: 0, count: 16) == Self.expectedMagic else {
            throw PatchfinderError.invalidFixture("expected 'dyld_v1  arm64e' dyld_shared_cache magic")
        }

        let mappingOffset = UInt64(try image.readUInt32(at: 0x10))
        let mappingCount = try image.readUInt32(at: 0x14)
        let csOffset = try image.readUInt64(at: 0x28)
        let csSize = try image.readUInt64(at: 0x30)

        guard mappingOffset >= UInt64(Self.headerMinimumSize),
              mappingCount > 0,
              mappingCount <= Self.maximumMappingCount
        else {
            throw PatchfinderError.invalidFixture("invalid dyld_shared_cache mapping table metadata")
        }

        let imageSize = UInt64(image.count)
        let mappingTableBytes = UInt64(mappingCount) * Self.mappingEntrySize
        guard mappingOffset <= imageSize,
              mappingTableBytes <= imageSize - mappingOffset
        else {
            throw PatchfinderError.invalidFixture("dyld_shared_cache mapping table extends past EOF")
        }

        guard csSize >= 12,
              csOffset <= imageSize,
              csSize <= imageSize - csOffset
        else {
            throw PatchfinderError.invalidFixture("invalid dyld_shared_cache code signature range")
        }

        var parsedMappings: [DyldCacheMapping] = []
        parsedMappings.reserveCapacity(Int(mappingCount))
        for index in 0..<Int(mappingCount) {
            let entryOffset = mappingOffset + UInt64(index) * Self.mappingEntrySize
            let address = try image.readUInt64(at: entryOffset)
            let size = try image.readUInt64(at: entryOffset + 8)
            let fileOffset = try image.readUInt64(at: entryOffset + 16)
            let maxProtection = try image.readUInt32(at: entryOffset + 24)
            let initialProtection = try image.readUInt32(at: entryOffset + 28)

            guard size > 0,
                  size <= UInt64.max - address,
                  fileOffset <= csOffset,
                  size <= csOffset - fileOffset
            else {
                throw PatchfinderError.invalidFixture("dyld_shared_cache mapping[\(index)] exceeds signed bounds")
            }

            let mapping = DyldCacheMapping(
                address: address,
                size: size,
                fileOffset: fileOffset,
                maxProtection: maxProtection,
                initialProtection: initialProtection
            )
            if parsedMappings.contains(where: { $0.virtualRange.overlaps(mapping.virtualRange) }) {
                throw PatchfinderError.invalidFixture("overlapping virtual ranges in dyld_shared_cache mappings")
            }
            parsedMappings.append(mapping)
        }

        let parsedCodeDirectory = try Self.parseCodeDirectory(
            in: image,
            superBlobOffset: csOffset,
            superBlobLimit: csSize
        )
        let parsedDylibs = try Self.discoverEmbeddedDylibs(
            in: image,
            mappings: parsedMappings
        )

        self.image = image
        self.mappings = parsedMappings
        self.codeSignatureOffset = csOffset
        self.codeSignatureSize = csSize
        self.codeDirectory = parsedCodeDirectory
        self.dylibs = parsedDylibs
    }

    public func fileOffset(forVirtualAddress address: UInt64, byteLength: UInt64 = 1) -> UInt64? {
        Self.fileOffset(forVirtualAddress: address, byteLength: byteLength, mappings: mappings)
    }

    /// Return the unique embedded `MH_DYLIB` matching `installName`, failing closed
    /// on zero or duplicate matches.
    public func dylib(named installName: String) throws -> DyldCacheDylib {
        let matches = dylibs.filter { $0.installName == installName }
        guard let match = matches.first, matches.count == 1 else {
            if matches.isEmpty {
                throw PatchfinderError.missingAnchor(installName)
            }
            throw PatchfinderError.ambiguousAnchor(installName, count: matches.count)
        }
        return match
    }

    private static func fileOffset(
        forVirtualAddress address: UInt64,
        byteLength: UInt64,
        mappings: [DyldCacheMapping]
    ) -> UInt64? {
        for mapping in mappings {
            guard address >= mapping.address else { continue }
            let delta = address - mapping.address
            if byteLength == 0 {
                if delta <= mapping.size {
                    return mapping.fileOffset + delta
                }
            } else if delta < mapping.size, byteLength <= mapping.size - delta {
                return mapping.fileOffset + delta
            }
        }
        return nil
    }

    private static func parseCodeDirectory(
        in image: BinaryImage,
        superBlobOffset: UInt64,
        superBlobLimit: UInt64
    ) throws -> DyldCacheCodeDirectory {
        let magic = try readBigEndianUInt32(in: image, at: superBlobOffset)
        guard magic == csMagicEmbeddedSignature else {
            throw PatchfinderError.invalidFixture(
                "expected CS_SuperBlob magic 0xfade0cc0, found \(magic.hex)"
            )
        }

        let length = UInt64(try readBigEndianUInt32(in: image, at: superBlobOffset + 4))
        let count = UInt64(try readBigEndianUInt32(in: image, at: superBlobOffset + 8))
        guard length >= 12,
              length <= superBlobLimit,
              count <= 1024,
              12 + count * 8 <= length
        else {
            throw PatchfinderError.invalidFixture("malformed CS_SuperBlob header")
        }

        var foundDirectories: [(slotType: UInt32, offset: UInt64, length: UInt64)] = []
        for index in 0..<Int(count) {
            let entryOffset = superBlobOffset + 12 + UInt64(index) * 8
            let slotType = try readBigEndianUInt32(in: image, at: entryOffset)
            let blobRelOffset = UInt64(try readBigEndianUInt32(in: image, at: entryOffset + 4))
            guard blobRelOffset >= 12 + count * 8,
                  blobRelOffset + 8 <= length
            else {
                throw PatchfinderError.invalidFixture("CS_BlobIndex[\(index)] out of bounds")
            }

            let blobAbsOffset = superBlobOffset + blobRelOffset
            let blobMagic = try readBigEndianUInt32(in: image, at: blobAbsOffset)
            let blobLength = UInt64(try readBigEndianUInt32(in: image, at: blobAbsOffset + 4))
            guard blobLength >= 8,
                  blobLength <= length - blobRelOffset
            else {
                throw PatchfinderError.invalidFixture("CS_Blob[\(index)] length out of bounds")
            }

            if blobMagic == csMagicCodeDirectory {
                foundDirectories.append((slotType, blobAbsOffset, blobLength))
            }
        }

        guard let directory = foundDirectories.first, foundDirectories.count == 1 else {
            throw PatchfinderError.invalidFixture(
                "expected unique CS_CodeDirectory blob, found \(foundDirectories.count)"
            )
        }
        guard directory.slotType == csSlotCodeDirectory else {
            throw PatchfinderError.invalidFixture(
                "unexpected CS_CodeDirectory slot type \(directory.slotType)"
            )
        }
        guard directory.length >= csCodeDirectoryMinSize else {
            throw PatchfinderError.invalidFixture("truncated CS_CodeDirectory")
        }

        let cd = directory.offset
        let version = try readBigEndianUInt32(in: image, at: cd + 8)
        let flags = try readBigEndianUInt32(in: image, at: cd + 12)
        let hashOffset = UInt64(try readBigEndianUInt32(in: image, at: cd + 16))
        let identOffset = UInt64(try readBigEndianUInt32(in: image, at: cd + 20))
        let nSpecialSlots = try readBigEndianUInt32(in: image, at: cd + 24)
        let nCodeSlots = try readBigEndianUInt32(in: image, at: cd + 28)
        let codeLimit32 = UInt64(try readBigEndianUInt32(in: image, at: cd + 32))

        let trailing = try image.bytes(at: cd + 36, count: 4)
        let hashSize = trailing[0]
        let hashType = trailing[1]
        let pageSizeLog2 = trailing[3]

        let codeLimit: UInt64
        if codeLimit32 == 0, version >= 0x20300, directory.length >= 64 {
            codeLimit = try readBigEndianUInt64(in: image, at: cd + 56)
        } else {
            codeLimit = codeLimit32
        }

        guard (flags & csAdhocFlag) != 0 else {
            throw PatchfinderError.invalidFixture("CS_CodeDirectory is not CS_ADHOC (flags=\(flags.hex))")
        }
        guard hashType == csHashTypeSHA256 else {
            throw PatchfinderError.invalidFixture("CS_CodeDirectory hashType \(hashType) != SHA-256 (2)")
        }
        guard hashSize == csHashSizeSHA256 else {
            throw PatchfinderError.invalidFixture("CS_CodeDirectory hashSize \(hashSize) != 32")
        }
        guard pageSizeLog2 == csPageSizeLog2_16K else {
            throw PatchfinderError.invalidFixture(
                "CS_CodeDirectory pageSizeLog2 \(pageSizeLog2) != 14 (16384 B)"
            )
        }
        guard codeLimit == superBlobOffset else {
            throw PatchfinderError.invalidFixture(
                "CS_CodeDirectory codeLimit \(codeLimit.hex) != codeSignatureOffset \(superBlobOffset.hex)"
            )
        }

        let pageSize: UInt64 = 1 << UInt64(pageSizeLog2)
        let expectedCodeSlots = (codeLimit + pageSize - 1) / pageSize
        guard nCodeSlots > 0, UInt64(nCodeSlots) == expectedCodeSlots else {
            throw PatchfinderError.invalidFixture(
                "CS_CodeDirectory nCodeSlots \(nCodeSlots) != expected \(expectedCodeSlots)"
            )
        }
        guard identOffset >= csCodeDirectoryMinSize, identOffset < directory.length else {
            throw PatchfinderError.invalidFixture("CS_CodeDirectory identOffset out of bounds")
        }
        guard hashOffset >= csCodeDirectoryMinSize,
              UInt64(nSpecialSlots) * UInt64(hashSize) <= hashOffset - csCodeDirectoryMinSize,
              hashOffset <= directory.length,
              UInt64(nCodeSlots) * UInt64(hashSize) <= directory.length - hashOffset
        else {
            throw PatchfinderError.invalidFixture("CS_CodeDirectory hash table out of bounds")
        }

        return DyldCacheCodeDirectory(
            superBlobOffset: superBlobOffset,
            codeDirectoryOffset: cd,
            flags: flags,
            nSpecialSlots: nSpecialSlots,
            nCodeSlots: nCodeSlots,
            codeLimit: codeLimit,
            hashSize: hashSize,
            hashType: hashType,
            pageSizeLog2: pageSizeLog2,
            pageSize: pageSize,
            hashTableFileOffset: cd + hashOffset
        )
    }

    private static func discoverEmbeddedDylibs(
        in image: BinaryImage,
        mappings: [DyldCacheMapping]
    ) throws -> [DyldCacheDylib] {
        var discovered: [DyldCacheDylib] = []
        var headerOffsets: [(UInt64, UInt64)] = []

        image.withRawBuffer { raw in
            let imageEnd = UInt64(raw.count)
            for mapping in mappings where mapping.isReadExecute {
                let mappingEnd = min(mapping.fileOffset + mapping.size, imageEnd)
                var offset = (mapping.fileOffset + subcachePageStride - 1) & ~(subcachePageStride - 1)
                while offset + 32 <= mappingEnd {
                    let pos = Int(offset)
                    if UInt32(littleEndian: raw.loadUnaligned(fromByteOffset: pos, as: UInt32.self)) == machMagic64,
                       UInt32(littleEndian: raw.loadUnaligned(fromByteOffset: pos + 4, as: UInt32.self)) == cpuTypeARM64,
                       UInt32(littleEndian: raw.loadUnaligned(fromByteOffset: pos + 12, as: UInt32.self)) == mhDylib
                    {
                        headerOffsets.append((offset, mappingEnd))
                    }
                    offset += subcachePageStride
                }
            }
        }
        for (offset, mappingEnd) in headerOffsets {
            discovered.append(try parseEmbeddedDylib(
                in: image,
                at: offset,
                mappingEnd: mappingEnd,
                mappings: mappings
            ))
        }
        return discovered
    }

    private static func parseEmbeddedDylib(
        in image: BinaryImage,
        at headerOffset: UInt64,
        mappingEnd: UInt64,
        mappings: [DyldCacheMapping]
    ) throws -> DyldCacheDylib {
        let commandCount = try image.readUInt32(at: headerOffset + 16)
        let sizeOfCommands = UInt64(try image.readUInt32(at: headerOffset + 20))
        let commandsStart = headerOffset + 32
        guard commandCount > 0,
              sizeOfCommands >= 8,
              sizeOfCommands <= mappingEnd - commandsStart
        else {
            throw PatchfinderError.invalidFixture(
                "malformed Mach-O load commands in DSC at \(headerOffset.hex)"
            )
        }

        let commandsEnd = commandsStart + sizeOfCommands
        var commandOffset = commandsStart
        var installName: String?
        var sections: [DyldCacheSection] = []

        for _ in 0..<commandCount {
            guard commandOffset + 8 <= commandsEnd else {
                throw PatchfinderError.invalidFixture(
                    "Mach-O load command overflows sizeofcmds at \(headerOffset.hex)"
                )
            }
            let command = try image.readUInt32(at: commandOffset)
            let commandSize = UInt64(try image.readUInt32(at: commandOffset + 4))
            guard commandSize >= 8,
                  commandSize <= commandsEnd - commandOffset
            else {
                throw PatchfinderError.invalidFixture(
                    "malformed Mach-O load command size at \(commandOffset.hex)"
                )
            }

            if command == lcIDDylib {
                guard installName == nil else {
                    throw PatchfinderError.invalidFixture(
                        "duplicate LC_ID_DYLIB in DSC image at \(headerOffset.hex)"
                    )
                }
                guard commandSize >= 24 else {
                    throw PatchfinderError.invalidFixture("short LC_ID_DYLIB at \(commandOffset.hex)")
                }
                let nameOffset = UInt64(try image.readUInt32(at: commandOffset + 8))
                guard nameOffset >= 24, nameOffset < commandSize else {
                    throw PatchfinderError.invalidFixture(
                        "invalid LC_ID_DYLIB name offset at \(commandOffset.hex)"
                    )
                }
                let nameBytes = try image.bytes(
                    at: commandOffset + nameOffset,
                    count: Int(commandSize - nameOffset)
                )
                guard let nulIndex = nameBytes.firstIndex(of: 0) else {
                    throw PatchfinderError.invalidFixture(
                        "unterminated LC_ID_DYLIB string at \(commandOffset.hex)"
                    )
                }
                installName = String(decoding: nameBytes[..<nulIndex], as: UTF8.self)
            } else if command == lcSegment64 {
                guard commandSize >= 72 else {
                    throw PatchfinderError.invalidFixture("short LC_SEGMENT_64 at \(commandOffset.hex)")
                }
                let sectionCount = try image.readUInt32(at: commandOffset + 64)
                guard 72 + UInt64(sectionCount) * 80 <= commandSize else {
                    throw PatchfinderError.invalidFixture(
                        "section table exceeds LC_SEGMENT_64 at \(commandOffset.hex)"
                    )
                }

                for sectionIndex in 0..<Int(sectionCount) {
                    let sectionOffset = commandOffset + 72 + UInt64(sectionIndex) * 80
                    let rawSectionName = try image.bytes(at: sectionOffset, count: 16)
                    let rawSegmentName = try image.bytes(at: sectionOffset + 16, count: 16)
                    let virtualAddress = try image.readUInt64(at: sectionOffset + 32)
                    let size = try image.readUInt64(at: sectionOffset + 40)

                    let sectionFileOffset = fileOffset(
                        forVirtualAddress: virtualAddress,
                        byteLength: size,
                        mappings: mappings
                    )
                    if sectionFileOffset == nil,
                       fileOffset(forVirtualAddress: virtualAddress, byteLength: 1, mappings: mappings) != nil
                    {
                        throw PatchfinderError.invalidFixture(
                            "DSC section \(String(decoding: rawSectionName.prefix { $0 != 0 }, as: UTF8.self)) overruns subcache mapping"
                        )
                    }

                    sections.append(
                        DyldCacheSection(
                            segmentName: String(
                                decoding: rawSegmentName.prefix { $0 != 0 },
                                as: UTF8.self
                            ),
                            name: String(
                                decoding: rawSectionName.prefix { $0 != 0 },
                                as: UTF8.self
                            ),
                            virtualAddress: virtualAddress,
                            size: size,
                            fileOffset: sectionFileOffset
                        )
                    )
                }
            }

            commandOffset += commandSize
        }

        guard let installName, !installName.isEmpty else {
            throw PatchfinderError.invalidFixture(
                "embedded MH_DYLIB at \(headerOffset.hex) missing LC_ID_DYLIB"
            )
        }
        return DyldCacheDylib(
            installName: installName,
            headerFileOffset: headerOffset,
            sections: sections
        )
    }

    private static func readBigEndianUInt32(in image: BinaryImage, at offset: UInt64) throws -> UInt32 {
        guard offset <= UInt64(image.count), 4 <= UInt64(image.count) - offset else {
            throw PatchfinderError.outOfBounds(offset: offset, length: 4)
        }
        return image.withRawBuffer { raw in
            UInt32(bigEndian: raw.loadUnaligned(fromByteOffset: Int(offset), as: UInt32.self))
        }
    }

    private static func readBigEndianUInt64(in image: BinaryImage, at offset: UInt64) throws -> UInt64 {
        guard offset <= UInt64(image.count), 8 <= UInt64(image.count) - offset else {
            throw PatchfinderError.outOfBounds(offset: offset, length: 8)
        }
        return image.withRawBuffer { raw in
            UInt64(bigEndian: raw.loadUnaligned(fromByteOffset: Int(offset), as: UInt64.self))
        }
    }
}
