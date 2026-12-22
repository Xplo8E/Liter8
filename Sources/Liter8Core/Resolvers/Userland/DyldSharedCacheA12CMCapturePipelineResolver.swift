import CryptoKit
import Foundation

/// Restores the authentic A12 `D33x` `CVAVideoPipelineDevice` selection in
/// `24B156` (iOS 27.2.1) `CMCapture` (`dyld_shared_cache_arm64e.13`):
/// `-[BWStreamingCVAFilterRenderer prepareForRenderingWithParameters:...]`
/// keeps a `"N104"` prefix branch and its `#0x12`/`#0x13` enum pair, while the
/// authentic `22H390` build tested `hasPrefix:@"D33"` and used `#0x6`/`#0x7`.
///
/// `D33` is a strict prefix of both `D331` and `D331p`, no other A12 board
/// starts with `D331`, and the `"N104"` cstring is consumed by exactly one
/// `adrp`/`add x2` site in `.13`, so the whole fix is two in-place records:
/// - the 4-byte cstring `"N104"` -> `"D331"` (the CFString `length` field stays
///   `4`, so `hasPrefix:` still compares four characters and matches both
///   boards without an embedded NUL),
/// - the enum base word `mov w8, #0x12` -> `mov w8, #0x6` (the following
///   `cmp w21, #2` / `cinc x2, x8, eq` then yield rear `6` / front `7`).
///
/// Every location is rediscovered from the input: the unique
/// `bl; mov x23, x0; adrp x2; add x2; bl; cbz; cmp w21, #2; mov w8, #N;
/// cinc x2, x8, eq; b` block, a `hasPrefix:` stub that trampolines into the
/// shared msgSend entry, the `__CFConstantString` it materializes, the exact
/// `"N104"` cstring, and the neighbouring `"D421"`/`"D431"` constants. The
/// touched `CS_CodeDirectory` SHA-256 page slots are emitted with the records.
public struct DyldSharedCacheA12CMCapturePipelineResolver: Sendable {
    public static let planName = "dsc-a12-camera-cva-cm"
    public static let dataSubcacheFilename = "dyld_shared_cache_arm64e.25.dylddata"

    private static let component = "dyld_shared_cache"
    private static let cmInstallName = "/System/Library/PrivateFrameworks/CMCapture.framework/CMCapture"

    private static let originalModelPrefix = "N104"
    private static let replacementModelPrefix = "D331"
    private static let rearNeighbourString = "D421"
    private static let frontNeighbourString = "D431"
    private static let expectedCFStringLength: UInt64 = 4
    private static let expectedCFStringFlags: UInt64 = 0x7C8
    private static let cfStringPointerMask: UInt64 = 0x0000_0003_FFFF_FFFF
    private static let dscValueAdd: UInt64 = 0x1_8000_0000

    // Rear/front CVAVideoPipelineDevice enum values of the authentic 22H390
    // D33 block (`w8 = 6`, `cinc` on `position == 2` yields front 7).
    private static let originalRearEnum: UInt32 = 0x12
    private static let replacementRearEnum: UInt32 = 0x6

    // ARM64 encodings of the `D33x` model-prefix block, matched with masks so
    // register and immediate fields stay semantic rather than byte-fixed:
    //   +0x00: bl   <model name>            (mask 0xfc00_0000 == 0x9400_0000)
    //   +0x04: mov  x23, x0                 (0xaa00_03f7)
    //   +0x08: adrp x2, <CFString page>     (mask 0x9f00_001f == 0x9000_0002)
    //   +0x0c: add  x2, x2, #<CFString off> (mask 0xffc0_03ff == 0x9100_0042)
    //   +0x10: bl   <hasPrefix:>            (mask 0xfc00_0000 == 0x9400_0000)
    //   +0x14: cbz  w0, <next block>        (mask 0xff00_001f == 0x3400_0000)
    //   +0x18: cmp  w21, #2                 (0x7100_0abf)
    //   +0x1c: mov  w8, #N                 (mask 0xff80_001f == 0x5280_0008)
    //   +0x20: cinc x2, x8, eq             (mask 0xffe0_0c00 == 0x9a80_0400)
    //   +0x24: b    <shared tail>          (mask 0xfc00_0000 == 0x1400_0000)
    private static let blMask: UInt32 = 0xFC00_0000
    private static let blValue: UInt32 = 0x9400_0000
    private static let bMask: UInt32 = 0xFC00_0000
    private static let bValue: UInt32 = 0x1400_0000
    private static let movX23X0: UInt32 = 0xAA00_03F7
    private static let adrpX2Mask: UInt32 = 0x9F00_001F
    private static let adrpX2Value: UInt32 = 0x9000_0002
    private static let addX2X2Mask: UInt32 = 0xFFC0_03FF
    private static let addX2X2Value: UInt32 = 0x9100_0042
    private static let cbzW0Mask: UInt32 = 0xFF00_001F
    private static let cbzW0Value: UInt32 = 0x3400_0000
    private static let cmpW21Two: UInt32 = 0x7100_0ABF
    private static let movW8Mask: UInt32 = 0xFF80_001F
    private static let movW8Value: UInt32 = 0x5280_0008
    private static let cincX2X8EqMask: UInt32 = 0xFFE0_0C00
    private static let cincX2X8EqValue: UInt32 = 0x9A80_0400
    private static let blockWordCount = 10

    // objc_msgSend stub shape: adrp x1; add x1, x1, #off; b <entry>; brk.
    private static let stubWordCount = 3
    private static let adrpX1Mask: UInt32 = 0x9F00_001F
    private static let adrpX1Value: UInt32 = 0x9000_0001
    private static let addX1X1Mask: UInt32 = 0xFFC0_03FF
    private static let addX1X1Value: UInt32 = 0x9100_0021
    private static let maxStubSearch = 64

    public init() {}

    // MARK: - Public API

    /// Resolves the `"N104"` -> `"D331"` prefix and `#0x12` -> `#0x6` enum
    /// records for `.13` `CMCapture`, plus one `CS_CodeDirectory` record per
    /// touched 16 KiB page.
    ///
    /// `image` is the `.13` subcache that owns both records; `dataImage` is the
    /// sibling `.25.dylddata` that holds the `__CFConstantString` objects: the
    /// `CMCapture` `__AUTH_CONST` segment is mapped there, so the CFString,
    /// its neighbours and any other reader have to be looked up in that
    /// subcache's own mapping table, not in `.13`.
    public func resolve(in image: BinaryImage, dataImage: BinaryImage) throws -> [PatchRecord] {
        let layout = try DyldSharedCacheLayout(image: image)
        let dataLayout = try DyldSharedCacheLayout(image: dataImage)
        let dylib = try layout.dylib(named: Self.cmInstallName)
        guard let textSec = dylib.section(segment: "__TEXT", named: "__text"),
              let textRange = textSec.fileRange,
              textRange.upperBound <= layout.codeDirectory.codeLimit,
              textRange.lowerBound.isMultiple(of: 4),
              textRange.count >= Self.blockWordCount * 4
        else {
            throw PatchfinderError.missingAnchor("\(Self.cmInstallName) __TEXT,__text")
        }

        let block = try findModelPrefixBlock(in: image, textVirtualAddress: textSec.virtualAddress, textRange: textRange)
        let site = try verifyModelPrefixSite(
            block: block,
            in: image,
            layout: layout,
            dataImage: dataImage,
            dataLayout: dataLayout
        )
        let cfStringVA = site.cfStringVA
        let cstringFO = site.cstringFileOffset
        let cstring = site.cstring
        let neighbourEvidence = site.neighbourEvidence

        // The cstring slot is exactly four bytes and the CFString length stays
        // 4, so the replacement must be the bare four characters: appending a
        // NUL would both overflow the record and put a NUL inside the compared
        // prefix. "D331" matches "D331" and "D331p" under hasPrefix:.
        let cstringClean = Data(Self.originalModelPrefix.utf8)
        let cstringApplied = Data(Self.replacementModelPrefix.utf8)
        let enumClean = encodeMovW8(Self.originalRearEnum)
        let enumApplied = encodeMovW8(Self.replacementRearEnum)
        guard cstringClean.count == cstringApplied.count else {
            throw PatchfinderError.invalidFixture(
                "model prefix \(Self.originalModelPrefix) and \(Self.replacementModelPrefix) differ in length"
            )
        }
        // The pre-image is the semantic clean value, never whatever was read: an
        // already-patched input must still produce the same record.
        guard cstring == cstringClean || cstring == cstringApplied else {
            throw PatchfinderError.preimageMismatch(
                id: "dsc.camera-cva-cm.model-prefix",
                offset: cstringFO,
                expected: cstringClean,
                found: cstring
            )
        }
        guard block.enumWord == enumClean || block.enumWord == enumApplied else {
            throw PatchfinderError.preimageMismatch(
                id: "dsc.camera-cva-cm.rear-enum",
                offset: block.enumFileOffset,
                expected: encodeWords([enumClean]),
                found: encodeWords([block.enumWord])
            )
        }
        let cstringIsApplied = cstring == cstringApplied
        let enumIsApplied = block.enumWord == enumApplied
        guard cstringIsApplied == enumIsApplied else {
            throw PatchfinderError.invalidFixture(
                "half-applied A12 CVA video pipeline state: cstring "
                    + (cstringIsApplied ? "patched" : "clean")
                    + ", enum " + (enumIsApplied ? "patched" : "clean")
            )
        }
        let isAlreadyApplied = cstringIsApplied

        let records = [
            PatchRecord(
                id: "dsc.camera-cva-cm.model-prefix",
                component: Self.component,
                offset: cstringFO,
                originalBytes: cstringClean,
                replacementBytes: cstringApplied,
                summary: "Restore D33x model prefix so D331/D331p select the A12 CVA video pipeline enums",
                evidence: [
                    "\(Self.cmInstallName) model-prefix block at \(block.virtualAddress.hex) (file offset \(block.fileOffset.hex))",
                    "CFString \(cfStringVA.hex) cstring \(cstringFO.hex), length \(Self.expectedCFStringLength) unchanged",
                ] + neighbourEvidence
            ),
            PatchRecord(
                id: "dsc.camera-cva-cm.rear-enum",
                component: Self.component,
                offset: block.enumFileOffset,
                originalBytes: encodeWords([enumClean]),
                replacementBytes: encodeWords([enumApplied]),
                summary: "Restore A12 rear CVAVideoPipelineDevice \(Self.originalRearEnum) to \(Self.replacementRearEnum)",
                evidence: [
                    "mov w8, #\(Self.originalRearEnum) at \(block.virtualAddress.hex) + 0x1c",
                    "cinc x2, x8, eq on position == 2 keeps front = \(Self.replacementRearEnum + 1)",
                ]
            ),
        ]

        let sorted = records.sorted { $0.offset < $1.offset }
        let csRecords = try buildPageHashRecords(
            for: sorted,
            in: image,
            codeDirectory: layout.codeDirectory,
            component: Self.component,
            isAlreadyApplied: isAlreadyApplied
        )
        return sorted + csRecords
    }

    /// Resolves using the sibling `.25.dylddata` next to `codeURL` (the `.13`
    /// subcache), rejecting a symlinked or missing data subcache.
    public static func resolveSibling(
        in codeImage: BinaryImage,
        siblingOf codeURL: URL
    ) throws -> [PatchRecord] {
        let siblingURL = codeURL.deletingLastPathComponent()
            .appendingPathComponent(dataSubcacheFilename)
        let resourceValues = try siblingURL.resourceValues(forKeys: [.isSymbolicLinkKey, .isRegularFileKey])
        guard resourceValues.isSymbolicLink != true, resourceValues.isRegularFile == true else {
            throw PatchfinderError.missingAnchor("regular non-symlink sibling \(dataSubcacheFilename)")
        }
        let dataImage = try BinaryImage(contentsOf: siblingURL)
        return try DyldSharedCacheA12CMCapturePipelineResolver().resolve(in: codeImage, dataImage: dataImage)
    }

    // MARK: - Semantic Discovery

    private struct ModelPrefixBlock {
        let virtualAddress: UInt64
        let fileOffset: UInt64
        let adrpWord: UInt32
        let addWord: UInt32
        let enumWord: UInt32
        let enumFileOffset: UInt64
    }

    private func findModelPrefixBlock(
        in image: BinaryImage,
        textVirtualAddress: UInt64,
        textRange: Range<UInt64>
    ) throws -> ModelPrefixBlock {
        var hits: [(offset: UInt64, words: [UInt32])] = []
        var offset = textRange.lowerBound
        while offset + UInt64(Self.blockWordCount * 4) <= textRange.upperBound {
            var words: [UInt32] = []
            words.reserveCapacity(Self.blockWordCount)
            for index in 0..<Self.blockWordCount {
                words.append(try image.readUInt32(at: offset + UInt64(index * 4)))
            }
            if matchesModelPrefixBlock(words) {
                hits.append((offset, words))
            }
            offset += 4
        }
        guard hits.count == 1 else {
            if hits.isEmpty {
                throw PatchfinderError.missingAnchor("\(Self.cmInstallName) D33x model-prefix block")
            }
            throw PatchfinderError.ambiguousAnchor("\(Self.cmInstallName) D33x model-prefix block", count: hits.count)
        }
        let hit = hits[0]
        return ModelPrefixBlock(
            virtualAddress: textVirtualAddress + (hit.offset - textRange.lowerBound),
            fileOffset: hit.offset,
            adrpWord: hit.words[2],
            addWord: hit.words[3],
            enumWord: hit.words[7],
            enumFileOffset: hit.offset + 7 * 4
        )
    }

    private func matchesModelPrefixBlock(_ words: [UInt32]) -> Bool {
        guard words.count == Self.blockWordCount else { return false }
        return (words[0] & Self.blMask) == Self.blValue
            && words[1] == Self.movX23X0
            && (words[2] & Self.adrpX2Mask) == Self.adrpX2Value
            && (words[3] & Self.addX2X2Mask) == Self.addX2X2Value
            && (words[4] & Self.blMask) == Self.blValue
            && (words[5] & Self.cbzW0Mask) == Self.cbzW0Value
            && words[6] == Self.cmpW21Two
            && (words[7] & Self.movW8Mask) == Self.movW8Value
            && (words[8] & Self.cincX2X8EqMask) == Self.cincX2X8EqValue
            && (words[9] & Self.bMask) == Self.bValue
    }

    private struct VerifiedSite {
        let cfStringVA: UInt64
        let cstringFileOffset: UInt64
        let cstring: Data
        let neighbourEvidence: [String]
    }

    /// Confirms the CFString the block materializes is the `"N104"` constant
    /// (`length == 4`), that no other code reads it, and that its `D421` /
    /// `D431` neighbours are still intact in the same method.
    private func verifyModelPrefixSite(
        block: ModelPrefixBlock,
        in image: BinaryImage,
        layout: DyldSharedCacheLayout,
        dataImage: BinaryImage,
        dataLayout: DyldSharedCacheLayout
    ) throws -> VerifiedSite {
        let cfStringVA = try decodeADRPAdd(
            adrp: block.adrpWord,
            add: block.addWord,
            pc: block.virtualAddress + 8,
            destinationRegister: 2
        )
        let cfString = try readCFConstantString(at: cfStringVA, in: dataImage, layout: dataLayout)

        let cstringFO = try requireFileOffset(
            for: cfString.cStringVA,
            byteLength: UInt64(Self.originalModelPrefix.utf8.count),
            layout: layout,
            label: "CFString cstring"
        )
        let cstring = try image.bytes(at: cstringFO, count: Self.originalModelPrefix.utf8.count)

        let neighbourVAs = [
            cfStringVA + 0x20: Self.rearNeighbourString,
            cfStringVA + 0x40: Self.frontNeighbourString,
        ]
        var neighbourEvidence: [String] = []
        for (va, expected) in neighbourVAs.sorted(by: { $0.key < $1.key }) {
            let neighbour = try readCFConstantString(at: va, in: dataImage, layout: dataLayout)
            let fo = try requireFileOffset(
                for: neighbour.cStringVA,
                byteLength: UInt64(expected.utf8.count + 1),
                layout: layout,
                label: "neighbour CFString \(expected)"
            )
            let bytes = try image.bytes(at: fo, count: expected.utf8.count + 1)
            guard bytes == nulTerminated(expected) else {
                throw PatchfinderError.preimageMismatch(
                    id: "dsc.camera-cva-cm.neighbour.\(expected)",
                    offset: fo,
                    expected: nulTerminated(expected),
                    found: bytes
                )
            }
            neighbourEvidence.append("\(expected) CFString at \(va.hex) -> cstring \(neighbour.cStringVA.hex)")
        }

        let consumerCount = try countADRPAddConsumers(of: cfStringVA, in: image, layout: layout)
            + countADRPAddConsumers(of: cfStringVA, in: dataImage, layout: dataLayout)
        guard consumerCount == 1 else {
            if consumerCount == 0 {
                throw PatchfinderError.missingAnchor("consumer of CFString at \(cfStringVA.hex)")
            }
            throw PatchfinderError.ambiguousAnchor("consumer of CFString at \(cfStringVA.hex)", count: consumerCount)
        }

        return VerifiedSite(
            cfStringVA: cfStringVA,
            cstringFileOffset: cstringFO,
            cstring: cstring,
            neighbourEvidence: neighbourEvidence
        )
    }

    private struct CFConstantString {
        let cStringVA: UInt64
        let length: UInt64
    }

    private func readCFConstantString(
        at va: UInt64,
        in image: BinaryImage,
        layout: DyldSharedCacheLayout
    ) throws -> CFConstantString {
        // struct __CFConstantString { isa; flags; char *cStringPtr; length; }
        let fo = try requireFileOffset(for: va, byteLength: 32, layout: layout, label: "CFString \(va.hex)")
        let flags = try image.readUInt64(at: fo + 8)
        let cStringPtr = try image.readUInt64(at: fo + 16)
        let length = try image.readUInt64(at: fo + 24)
        guard flags == Self.expectedCFStringFlags else {
            throw PatchfinderError.preimageMismatch(
                id: "dsc.camera-cva-cm.cfstring.\(va.hex).flags",
                offset: fo + 8,
                expected: encodeWords64(Self.expectedCFStringFlags),
                found: encodeWords64(flags)
            )
        }
        guard length == Self.expectedCFStringLength else {
            throw PatchfinderError.invalidFixture(
                "CFString at \(va.hex) has length \(length), expected \(Self.expectedCFStringLength)"
            )
        }
        // The cStringPtr is a plain (non-auth) pointer whose low 34 bits are a
        // runtime offset from valueAdd; the high bits carry chained-fixup state.
        guard (cStringPtr >> 63) == 0 else {
            throw PatchfinderError.invalidFixture("CFString at \(va.hex) cStringPtr is authenticated")
        }
        return CFConstantString(
            cStringVA: Self.dscValueAdd + (cStringPtr & Self.cfStringPointerMask),
            length: length
        )
    }

    // MARK: - Instruction Helpers

    private func encodeMovW8(_ value: UInt32) -> UInt32 {
        // movz w8, #value (single halfword, shift 0)
        0x5280_0008 | ((value & 0xFFFF) << 5)
    }

    private func requireFileOffset(
        for va: UInt64,
        byteLength: UInt64,
        layout: DyldSharedCacheLayout,
        label: String
    ) throws -> UInt64 {
        guard let fo = layout.fileOffset(forVirtualAddress: va, byteLength: byteLength) else {
            throw PatchfinderError.missingAnchor("\(label) at \(va.hex)")
        }
        return fo
    }

    private func nulTerminated(_ string: String) -> Data {
        var data = Data(string.utf8)
        data.append(0)
        return data
    }

    private func encodeWords(_ words: [UInt32]) -> Data {
        var out = Data(capacity: words.count * 4)
        for word in words {
            var le = word.littleEndian
            withUnsafeBytes(of: &le) { out.append(contentsOf: $0) }
        }
        return out
    }

    private func encodeWords64(_ value: UInt64) -> Data {
        var le = value.littleEndian
        return withUnsafeBytes(of: &le) { Data($0) }
    }

}

// MARK: - CS_CodeDirectory page hashes

private func buildPageHashRecords(
    for sortedDataRecords: [PatchRecord],
    in image: BinaryImage,
    codeDirectory: DyldCacheCodeDirectory,
    component: String,
    isAlreadyApplied: Bool
) throws -> [PatchRecord] {
    let pageSize = codeDirectory.pageSize
    var recordsByPage: [Int: [PatchRecord]] = [:]

    for record in sortedDataRecords {
        let start = record.offset
        let end = start + UInt64(record.originalBytes.count)
        let firstPage = Int(start / pageSize)
        let lastPage = Int((end - 1) / pageSize)
        for pageIndex in firstPage...lastPage {
            recordsByPage[pageIndex, default: []].append(record)
        }
    }

    var csRecords: [PatchRecord] = []
    csRecords.reserveCapacity(recordsByPage.count)

    for pageIndex in recordsByPage.keys.sorted() {
        let pageStart = UInt64(pageIndex) * pageSize
        let pageEnd = min(pageStart + pageSize, codeDirectory.codeLimit)
        let currentSlice = try image.bytes(at: pageStart, count: Int(pageEnd - pageStart))

        var prePage = currentSlice
        var postPage = currentSlice

        for record in recordsByPage[pageIndex] ?? [] {
            let recStart = record.offset
            let recEnd = recStart + UInt64(record.originalBytes.count)
            let overlapStart = max(pageStart, recStart)
            let overlapEnd = min(pageEnd, recEnd)

            let pageSubStart = Int(overlapStart - pageStart)
            let pageSubEnd = Int(overlapEnd - pageStart)
            let recSubStart = Int(overlapStart - recStart)
            let recSubEnd = Int(overlapEnd - recStart)

            prePage.replaceSubrange(
                pageSubStart..<pageSubEnd,
                with: record.originalBytes[recSubStart..<recSubEnd]
            )
            postPage.replaceSubrange(
                pageSubStart..<pageSubEnd,
                with: record.replacementBytes[recSubStart..<recSubEnd]
            )
        }

        let preHash = Data(SHA256.hash(data: prePage))
        let postHash = Data(SHA256.hash(data: postPage))
        guard preHash != postHash else {
            throw PatchfinderError.invalidFixture(
                "SHA-256 pre and post digests collided for page \(pageIndex)"
            )
        }

        let slotID = "dsc.codesignature.page-\(pageIndex)"
        let slotOffset = try codeDirectory.codeSlotOffset(forPage: pageIndex)
        let currentSlot = try image.bytes(at: slotOffset, count: Int(codeDirectory.hashSize))
        let expectedSlot = isAlreadyApplied ? postHash : preHash
        guard currentSlot == expectedSlot else {
            throw PatchfinderError.preimageMismatch(
                id: slotID,
                offset: slotOffset,
                expected: expectedSlot,
                found: currentSlot
            )
        }

        csRecords.append(
            PatchRecord(
                id: slotID,
                component: component,
                offset: slotOffset,
                originalBytes: preHash,
                replacementBytes: postHash,
                summary: "Update CS_CodeDirectory SHA-256 slot for modified 16 KiB page \(pageIndex)",
                evidence: [
                    "CS_CodeDirectory page \(pageIndex) (\(pageStart.hex)..\(pageEnd.hex))",
                    "hash slot at \(slotOffset.hex)",
                ]
            )
        )
    }

    return csRecords
}

// MARK: - Consumer scan

/// Counts every `adrp xN; add xN, xN, #off` pair in a subcache that
/// materializes `targetVA`, so a second reader of the CFString is caught.
private func countADRPAddConsumers(
    of targetVA: UInt64,
    in image: BinaryImage,
    layout: DyldSharedCacheLayout
) throws -> Int {
    var count = 0
    for mapping in layout.mappings {
        var offset = (mapping.fileOffset + 3) & ~UInt64(3)
        let end = mapping.fileOffset + mapping.size
        while offset + 8 <= end {
            let w0 = try image.readUInt32(at: offset)
            if (w0 & 0x9F00_0000) == 0x9000_0000 {
                let w1 = try image.readUInt32(at: offset + 4)
                let rd = w0 & 0x1F
                if (w1 & 0xFFC0_03FF) == (0x9100_0000 | (rd << 5) | rd) {
                    let pc = mapping.address + (offset - mapping.fileOffset)
                    if let va = try? decodeADRPAdd(adrp: w0, add: w1, pc: pc, destinationRegister: rd),
                       va == targetVA
                    {
                        count += 1
                    }
                }
            }
            offset += 4
        }
    }
    return count
}

// MARK: - ADRP decoding

private func decodeADRPAdd(
    adrp: UInt32,
    add: UInt32,
    pc: UInt64,
    destinationRegister: UInt32
) throws -> UInt64 {
    guard (adrp & 0x9F00_001F) == (0x9000_0000 | destinationRegister),
          (add & 0xFFC0_03FF) == (0x9100_0000 | (destinationRegister << 5) | destinationRegister)
    else {
        throw PatchfinderError.invalidFixture("expected adrp/add x\(destinationRegister) pair")
    }
    let page = decodeADRPPage(word: adrp, pc: pc)
    return page + UInt64((add >> 10) & 0xFFF)
}

private func decodeADRPPage(word: UInt32, pc: UInt64) -> UInt64 {
    let immlo = Int64((word >> 29) & 0x3)
    let immhi = Int64((word >> 5) & 0x7_FFFF)
    var imm = (immhi << 2) | immlo
    if (imm & (1 << 20)) != 0 {
        imm -= (1 << 21)
    }
    let pcPage = Int64(pc & ~UInt64(0xFFF))
    return UInt64(bitPattern: pcPage + (imm << 12))
}
