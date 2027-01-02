import CryptoKit
import Foundation
import XCTest
@testable import Liter8Core

final class DyldSharedCacheA12CMCapturePipelineResolverTests: XCTestCase {
    private let resolver = DyldSharedCacheA12CMCapturePipelineResolver()

    func testResolvesExactRecordsAndIsIdempotent() throws {
        let builder = SyntheticCVAVideoPipelineBuilder()
        let codeImage = builder.buildCodeImage()
        let dataImage = builder.buildDataImage()

        let records = try resolver.resolve(in: codeImage, dataImage: dataImage)
        // Two data records (sorted by file offset) plus one CS slot per page.
        let dataRecords = records.filter { !$0.id.hasPrefix("dsc.codesignature.") }
        XCTAssertEqual(Set(dataRecords.map(\.id)), [
            "dsc.camera-cva-cm.model-prefix",
            "dsc.camera-cva-cm.rear-enum",
        ])
        let prefix = try XCTUnwrap(dataRecords.first { $0.id == "dsc.camera-cva-cm.model-prefix" })
        XCTAssertEqual(prefix.originalBytes, Data("N104".utf8))
        XCTAssertEqual(prefix.replacementBytes, Data("D331".utf8))
        let enumRec = try XCTUnwrap(dataRecords.first { $0.id == "dsc.camera-cva-cm.rear-enum" })
        XCTAssertEqual(enumRec.originalBytes, words(0x5280_0248))
        XCTAssertEqual(enumRec.replacementBytes, words(0x5280_00C8))
        // The CFString length field is untouched at 4, so hasPrefix: still
        // compares four characters against "D331" / "D331p".
        XCTAssertEqual(try dataImage.readUInt64(at: builder.cfStringFileOffset + 24), 4)
        XCTAssertEqual(records.filter { $0.id.hasPrefix("dsc.codesignature.") }.count, 2)

        // Clean -> patched.
        let applied = try GuardedPatchApplier.apply(records, to: codeImage)
        XCTAssertTrue(applied.dispositions.values.allSatisfy { $0 == .applied })
        let patched = BinaryImage(data: applied.data)
        try assertAllCodeDirectorySlotsMatch(in: patched)
        XCTAssertEqual(try patched.bytes(at: builder.cstringFileOffset, count: 4), Data("D331".utf8))
        XCTAssertEqual(try patched.readUInt32(at: builder.enumFileOffset), 0x5280_00C8)

        // Patched -> alreadyApplied, byte identical.
        let reRecords = try resolver.resolve(in: patched, dataImage: dataImage)
        XCTAssertEqual(reRecords, records)
        let reApplied = try GuardedPatchApplier.apply(reRecords, to: patched)
        XCTAssertEqual(reApplied.data, applied.data)
        XCTAssertTrue(reApplied.dispositions.values.allSatisfy { $0 == .alreadyApplied })
    }

    func testFailsClosedOnHalfAppliedWrongNeighbourDuplicateAndWrongPreimage() throws {
        let builder = SyntheticCVAVideoPipelineBuilder()

        // 1. Half-applied: cstring rewritten, enum word still clean.
        var cstringOnly = builder.buildCodeImage().data
        cstringOnly.replaceSubrange(
            Int(builder.cstringFileOffset)..<(Int(builder.cstringFileOffset) + 4),
            with: Data("D331".utf8)
        )
        recomputeCodeDirectory(in: &cstringOnly, csOffset: builder.csOffset)
        XCTAssertThrowsError(
            try resolver.resolve(in: BinaryImage(data: cstringOnly), dataImage: builder.buildDataImage())
        ) { error in
            guard case PatchfinderError.invalidFixture = error else {
                XCTFail("expected invalidFixture, got \(error)")
                return
            }
        }

        // 2. Half-applied: enum word only.
        var enumOnly = builder.buildCodeImage().data
        enumOnly.replaceSubrange(
            Int(builder.enumFileOffset)..<(Int(builder.enumFileOffset) + 4),
            with: words(0x5280_00C8)
        )
        recomputeCodeDirectory(in: &enumOnly, csOffset: builder.csOffset)
        XCTAssertThrowsError(
            try resolver.resolve(in: BinaryImage(data: enumOnly), dataImage: builder.buildDataImage())
        ) { error in
            guard case PatchfinderError.invalidFixture = error else {
                XCTFail("expected invalidFixture, got \(error)")
                return
            }
        }

        // 3. Wrong mov w8 pre-image: the block still matches structurally (the
        // mov mask keeps register and opcode), so the enum pre-image check is
        // what rejects it.
        var wrongEnum = builder.buildCodeImage().data
        wrongEnum.replaceSubrange(
            Int(builder.enumFileOffset)..<(Int(builder.enumFileOffset) + 4),
            with: words(0x5280_01A8)
        )
        recomputeCodeDirectory(in: &wrongEnum, csOffset: builder.csOffset)
        XCTAssertThrowsError(
            try resolver.resolve(in: BinaryImage(data: wrongEnum), dataImage: builder.buildDataImage())
        ) { error in
            guard case PatchfinderError.preimageMismatch = error else {
                XCTFail("expected preimageMismatch, got \(error)")
                return
            }
        }

        // 4. Missing neighbour corroboration: D431 cstring replaced by D79.
        var badNeighbour = builder.buildDataImage().data
        let d431FO = builder.d431CStringFileOffset
        badNeighbour.replaceSubrange(Int(d431FO)..<(Int(d431FO) + 3), with: Data("D79".utf8))
        XCTAssertThrowsError(
            try resolver.resolve(in: builder.buildCodeImage(), dataImage: BinaryImage(data: badNeighbour))
        ) { error in
            guard case PatchfinderError.preimageMismatch = error else {
                XCTFail("expected preimageMismatch, got \(error)")
                return
            }
        }

        // 5. Duplicate consumer of the same CFString -> ambiguousAnchor.
        let dup = SyntheticCVAVideoPipelineBuilder(duplicateConsumer: true)
        XCTAssertThrowsError(
            try resolver.resolve(in: dup.buildCodeImage(), dataImage: dup.buildDataImage())
        ) { error in
            guard case PatchfinderError.ambiguousAnchor(_, count: 2) = error else {
                XCTFail("expected ambiguousAnchor(2), got \(error)")
                return
            }
        }

        // 6. CFString length drift (4 -> 3) is rejected instead of assuming 4.
        var shortLength = builder.buildDataImage().data
        var three = UInt64(3).littleEndian
        withUnsafeBytes(of: &three) {
            shortLength.replaceSubrange(
                Int(builder.cfStringFileOffset + 24)..<(Int(builder.cfStringFileOffset) + 32),
                with: $0
            )
        }
        XCTAssertThrowsError(
            try resolver.resolve(in: builder.buildCodeImage(), dataImage: BinaryImage(data: shortLength))
        ) { error in
            guard case PatchfinderError.invalidFixture = error else {
                XCTFail("expected invalidFixture, got \(error)")
                return
            }
        }

        // 7. Stale CS slot on the touched page -> preimageMismatch.
        var staleCS = builder.buildCodeImage().data
        let records = try resolver.resolve(in: builder.buildCodeImage(), dataImage: builder.buildDataImage())
        let csRec = try XCTUnwrap(records.first { $0.id.hasPrefix("dsc.codesignature.page-") })
        staleCS[Int(csRec.offset)] ^= 0xFF
        XCTAssertThrowsError(
            try resolver.resolve(in: BinaryImage(data: staleCS), dataImage: builder.buildDataImage())
        ) { error in
            guard case PatchfinderError.preimageMismatch = error else {
                XCTFail("expected preimageMismatch, got \(error)")
                return
            }
        }
    }

    func testSiblingLookupRejectsSymlinkedDataSubcache() throws {
        let builder = SyntheticCVAVideoPipelineBuilder()
        let tmp = FileManager.default.temporaryDirectory
            .appendingPathComponent("l8-cva-cm-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmp) }

        let realData = tmp.appendingPathComponent("real-data")
        try builder.buildDataImage().data.write(to: realData)
        let sibling = tmp.appendingPathComponent(DyldSharedCacheA12CMCapturePipelineResolver.dataSubcacheFilename)
        try FileManager.default.createSymbolicLink(at: sibling, withDestinationURL: realData)

        let codeImage = builder.buildCodeImage()
        let codeURL = tmp.appendingPathComponent("dyld_shared_cache_arm64e.13")
        try codeImage.data.write(to: codeURL)
        XCTAssertThrowsError(
            try DyldSharedCacheA12CMCapturePipelineResolver.resolveSibling(in: codeImage, siblingOf: codeURL)
        ) { error in
            guard case PatchfinderError.missingAnchor = error else {
                XCTFail("expected missingAnchor for symlinked sibling, got \(error)")
                return
            }
        }
    }

    func testReal24B156CMCaptureWhenProvided() throws {
        guard let dyldDir = ProcessInfo.processInfo.environment["LITER8_REAL_24B156_DYLD_DIR"],
              !dyldDir.isEmpty
        else {
            throw XCTSkip("LITER8_REAL_24B156_DYLD_DIR not set")
        }
        let dirURL = URL(fileURLWithPath: dyldDir)
        let codeURL = dirURL.appendingPathComponent("dyld_shared_cache_arm64e.13")
        let dataURL = dirURL.appendingPathComponent(DyldSharedCacheA12CMCapturePipelineResolver.dataSubcacheFilename)
        let codeImage = try BinaryImage(contentsOf: codeURL)
        let dataImage = try BinaryImage(contentsOf: dataURL)

        // CFString at 0x1e559f148 is length 4: the replacement must stay 4 bytes.
        let records = try resolver.resolve(in: codeImage, dataImage: dataImage)
        XCTAssertEqual(records.count, 4)
        XCTAssertEqual(records[0].replacementBytes, words(0x5280_00C8))
        XCTAssertEqual(records[1].replacementBytes, Data("D331".utf8))

        let applied = try GuardedPatchApplier.apply(records, to: codeImage)
        let patched = BinaryImage(data: applied.data)
        try assertAllCodeDirectorySlotsMatch(in: patched)
        let reRecords = try resolver.resolve(in: patched, dataImage: dataImage)
        XCTAssertEqual(reRecords, records)
        let reApplied = try GuardedPatchApplier.apply(reRecords, to: patched)
        XCTAssertEqual(reApplied.data, applied.data)
        XCTAssertTrue(reApplied.dispositions.values.allSatisfy { $0 == .alreadyApplied })
    }

    // MARK: - Helpers

    private func words(_ values: UInt32...) -> Data {
        words(values)
    }

    private func words(_ values: [UInt32]) -> Data {
        var out = Data()
        for value in values {
            var le = value.littleEndian
            withUnsafeBytes(of: &le) { out.append(contentsOf: $0) }
        }
        return out
    }
}

// MARK: - Synthetic Builder

/// Builds a minimal `.13`-shaped code subcache with an embedded `CMCapture`
/// Mach-O plus a `.25.dylddata`-shaped data subcache holding the CFString.
private struct SyntheticCVAVideoPipelineBuilder {
    let duplicateConsumer: Bool

    let baseVA: UInt64 = 0x1B040_0000
    let dataVA: UInt64 = 0x1E00E_0000
    let valueAdd: UInt64 = 0x1_8000_0000
    let csOffset: UInt64 = 0x10000
    let codeMappingFO: UInt64 = 0x4000
    let dataMappingFO: UInt64 = 0x4000
    let dataCSOffset: UInt64 = 0x8000

    // Layout inside the code subcache (VA offsets from baseVA).
    let textVAOffset: UInt64 = 0x2000
    // Kept on a different 16 KiB page than the enum word (file page 1 vs 2) so
    // each record exercises its own CS_CodeDirectory slot.
    let cstringVAOffset: UInt64 = 0x1000
    // Puts the enum word on its own 16 KiB page so the plan spans two CS slots.
    let blockPageOffset: UInt64 = 0x5000
    let stubVAOffset: UInt64 = 0x3000
    // CFString slots inside the data subcache.
    let cfStringVAOffset: UInt64 = 0x1000

    init(duplicateConsumer: Bool = false) {
        self.duplicateConsumer = duplicateConsumer
    }

    var cfStringVA: UInt64 { dataVA + cfStringVAOffset }
    var cstringVA: UInt64 { baseVA + cstringVAOffset }
    var cfStringFileOffset: UInt64 { dataMappingFO + cfStringVAOffset }
    /// The D431 cstring lives 10 bytes after "N104" in the code subcache.
    var d431CStringFileOffset: UInt64 { codeMappingFO + cstringVAOffset + 10 }
    var enumFileOffset: UInt64 { codeMappingFO + blockPageOffset + 7 * 4 }
    var cstringFileOffset: UInt64 { codeMappingFO + cstringVAOffset }

    func buildCodeImage() -> BinaryImage {
        var bytes = Data(repeating: 0, count: Int(csOffset + 0x4000))

        bytes.replaceSubrange(0..<16, with: Data("dyld_v1  arm64e\0".utf8))
        writeU32(0x100, into: &bytes, at: 0x10)
        writeU32(1, into: &bytes, at: 0x14)
        writeU64(csOffset, into: &bytes, at: 0x28)
        writeU64(0x4000, into: &bytes, at: 0x30)

        writeU64(baseVA, into: &bytes, at: 0x100)
        writeU64(csOffset - codeMappingFO, into: &bytes, at: 0x108)
        writeU64(codeMappingFO, into: &bytes, at: 0x110)
        writeU32(5, into: &bytes, at: 0x118)
        writeU32(5, into: &bytes, at: 0x11C)

        // Embedded MH_DYLIB at the start of the mapping.
        let machOFO = Int(codeMappingFO)
        writeU32(0xFEED_FACF, into: &bytes, at: machOFO)
        writeU32(0x0100_000C, into: &bytes, at: machOFO + 4)
        writeU32(6, into: &bytes, at: machOFO + 12)
        writeU32(2, into: &bytes, at: machOFO + 16)

        let installName = "/System/Library/PrivateFrameworks/CMCapture.framework/CMCapture"
        let nameData = Data((installName + "\0").utf8)
        let idCmdSize = UInt32((24 + nameData.count + 7) & ~7)
        let segCmdSize: UInt32 = 72 + 80
        writeU32(idCmdSize + segCmdSize, into: &bytes, at: machOFO + 20)

        var cmdOff = machOFO + 32
        writeU32(0x0D, into: &bytes, at: cmdOff)
        writeU32(idCmdSize, into: &bytes, at: cmdOff + 4)
        writeU32(24, into: &bytes, at: cmdOff + 8)
        bytes.replaceSubrange((cmdOff + 24)..<(cmdOff + 24 + nameData.count), with: nameData)
        cmdOff += Int(idCmdSize)

        writeU32(0x19, into: &bytes, at: cmdOff)
        writeU32(segCmdSize, into: &bytes, at: cmdOff + 4)
        bytes.replaceSubrange((cmdOff + 8)..<(cmdOff + 14), with: Data("__TEXT".utf8))
        writeU64(baseVA, into: &bytes, at: cmdOff + 24)
        writeU64(csOffset - codeMappingFO, into: &bytes, at: cmdOff + 32)
        writeU32(1, into: &bytes, at: cmdOff + 64)
        let secOff = cmdOff + 72
        bytes.replaceSubrange(secOff..<(secOff + 6), with: Data("__text".utf8))
        bytes.replaceSubrange((secOff + 16)..<(secOff + 22), with: Data("__TEXT".utf8))
        writeU64(baseVA + textVAOffset, into: &bytes, at: secOff + 32)
        // __text spans everything up to the code signature: cstring page, stub
        // and block page.
        writeU64(csOffset - codeMappingFO - textVAOffset, into: &bytes, at: secOff + 40)

        // D33x model-prefix block at blockPageOffset.
        // The block lives at file offset codeMappingFO + blockPageOffset, which
        // is VA baseVA + blockPageOffset only because the mapping starts at
        // baseVA; adrp must be encoded against the real PC.
        let blockFO = Int(codeMappingFO + blockPageOffset)
        let blockPC = baseVA + blockPageOffset
        let block: [UInt32] = [
            0x9400_0001,             // bl model name
            0xAA00_03F7,             // mov x23, x0
            adrp(rd: 2, pc: blockPC + 8, target: cfStringVA),
            addImm(rd: 2, rn: 2, imm: UInt32(cfStringVA & 0xFFF)),
            0x9400_0002,             // bl hasPrefix:
            0x3400_00A0,             // cbz w0, +0x14
            0x7100_0ABF,             // cmp w21, #2
            0x5280_0248,             // mov w8, #0x12
            0x9A88_1502,             // cinc x2, x8, eq
            0x1400_0017,             // b tail
        ]
        for (index, word) in block.enumerated() {
            writeU32(word, into: &bytes, at: blockFO + index * 4)
        }

        if duplicateConsumer {
            let dupFO = Int(codeMappingFO + blockPageOffset + 0x400)
            let dupPC = baseVA + blockPageOffset + 0x400
            writeU32(adrp(rd: 2, pc: dupPC, target: cfStringVA), into: &bytes, at: dupFO)
            writeU32(addImm(rd: 2, rn: 2, imm: UInt32(cfStringVA & 0xFFF)), into: &bytes, at: dupFO + 4)
        }

        // Model strings consumed by the block: "N104" plus neighbours.
        bytes.replaceSubrange(Int(cstringFileOffset)..<(Int(cstringFileOffset) + 4), with: Data("N104".utf8))
        bytes.replaceSubrange((Int(cstringFileOffset) + 5)..<(Int(cstringFileOffset) + 9), with: Data("D421".utf8))
        bytes.replaceSubrange((Int(cstringFileOffset) + 10)..<(Int(cstringFileOffset) + 14), with: Data("D431".utf8))

        // hasPrefix: stub: adrp x1; add x1, x1, #off; b <msgSend entry>.
        let stubFO = Int(codeMappingFO + stubVAOffset)
        let stubPC = baseVA + stubVAOffset
        let selectorVA = baseVA + 0x5000
        writeU32(adrp(rd: 1, pc: stubPC, target: selectorVA), into: &bytes, at: stubFO)
        writeU32(addImm(rd: 1, rn: 1, imm: UInt32(selectorVA & 0xFFF)), into: &bytes, at: stubFO + 4)
        writeU32(0x1400_0010, into: &bytes, at: stubFO + 8)
        writeU32(0xD420_0020, into: &bytes, at: stubFO + 12)

        recomputeCodeDirectory(in: &bytes, csOffset: csOffset)
        return BinaryImage(data: bytes)
    }

    func buildDataImage() -> BinaryImage {
        var bytes = Data(repeating: 0, count: Int(dataCSOffset + 0x4000))

        bytes.replaceSubrange(0..<16, with: Data("dyld_v1  arm64e\0".utf8))
        writeU32(0x100, into: &bytes, at: 0x10)
        writeU32(1, into: &bytes, at: 0x14)
        writeU64(dataCSOffset, into: &bytes, at: 0x28)
        writeU64(0x4000, into: &bytes, at: 0x30)

        writeU64(dataVA, into: &bytes, at: 0x100)
        writeU64(dataCSOffset - dataMappingFO, into: &bytes, at: 0x108)
        writeU64(dataMappingFO, into: &bytes, at: 0x110)
        writeU32(3, into: &bytes, at: 0x118)
        writeU32(3, into: &bytes, at: 0x11C)

        // __CFConstantString { isa; flags; cStringPtr; length } for N104/D421/D431.
        let entries: [(offset: UInt64, cstringOff: UInt64)] = [
            (0x00, 0), (0x20, 5), (0x40, 10),
        ]
        for entry in entries {
            let fo = Int(dataMappingFO + cfStringVAOffset + entry.offset)
            writeU64(0x802D_AB84_6DDA_4FC0, into: &bytes, at: fo)
            writeU64(0x7C8, into: &bytes, at: fo + 8)
            writeU64((cstringVA - valueAdd + entry.cstringOff) & 0x3_FFFF_FFFF, into: &bytes, at: fo + 16)
            writeU64(4, into: &bytes, at: fo + 24)
        }
        // The data subcache also carries the D42/D43 short prefix constants.
        let shortFO = Int(dataMappingFO + cfStringVAOffset + 0x200)
        writeU64(0x802D_AB84_6DDA_4FC0, into: &bytes, at: shortFO)
        writeU64(0x7C8, into: &bytes, at: shortFO + 8)
        writeU64(cstringVA - valueAdd + 0x100, into: &bytes, at: shortFO + 16)
        writeU64(3, into: &bytes, at: shortFO + 24)

        recomputeCodeDirectory(in: &bytes, csOffset: dataCSOffset)
        return BinaryImage(data: bytes)
    }

    private func adrp(rd: UInt32, pc: UInt64, target: UInt64) -> UInt32 {
        let delta = Int64(target & ~UInt64(0xFFF)) - Int64(pc & ~UInt64(0xFFF))
        let pages = delta >> 12
        let imm = UInt32(bitPattern: Int32(pages)) & 0x1F_FFFF
        return 0x9000_0000 | ((imm & 3) << 29) | (((imm >> 2) & 0x7_FFFF) << 5) | rd
    }

    private func addImm(rd: UInt32, rn: UInt32, imm: UInt32) -> UInt32 {
        0x9100_0000 | ((imm & 0xFFF) << 10) | (rn << 5) | rd
    }
}

// MARK: - Shared Fixture Helpers

private func assertAllCodeDirectorySlotsMatch(in image: BinaryImage) throws {
    let cd = try DyldSharedCacheLayout(image: image).codeDirectory
    for pageIndex in 0..<Int(cd.nCodeSlots) {
        let start = UInt64(pageIndex) * cd.pageSize
        let end = min(start + cd.pageSize, cd.codeLimit)
        let page = try image.bytes(at: start, count: Int(end - start))
        let digest = Data(SHA256.hash(data: page))
        let slot = try image.bytes(at: cd.codeSlotOffset(forPage: pageIndex), count: Int(cd.hashSize))
        XCTAssertEqual(slot, digest, "CS slot mismatch on page \(pageIndex)")
    }
}

private func recomputeCodeDirectory(in bytes: inout Data, csOffset: UInt64) {
    let pageSize: UInt64 = 0x4000
    let nCodeSlots = Int((csOffset + pageSize - 1) / pageSize)
    let cdStart = Int(csOffset) + 20
    let hashOff: UInt32 = 44 + 16
    let cdLen = Int(hashOff) + nCodeSlots * 32
    let sbLen = 20 + cdLen

    writeBE32(0xFADE_0CC0, into: &bytes, at: Int(csOffset))
    writeBE32(UInt32(sbLen), into: &bytes, at: Int(csOffset) + 4)
    writeBE32(1, into: &bytes, at: Int(csOffset) + 8)
    writeBE32(0, into: &bytes, at: Int(csOffset) + 12)
    writeBE32(20, into: &bytes, at: Int(csOffset) + 16)

    writeBE32(0xFADE_0C02, into: &bytes, at: cdStart)
    writeBE32(UInt32(cdLen), into: &bytes, at: cdStart + 4)
    writeBE32(0x20400, into: &bytes, at: cdStart + 8)
    writeBE32(0x2, into: &bytes, at: cdStart + 12)
    writeBE32(hashOff, into: &bytes, at: cdStart + 16)
    writeBE32(44, into: &bytes, at: cdStart + 20)
    writeBE32(0, into: &bytes, at: cdStart + 24)
    writeBE32(UInt32(nCodeSlots), into: &bytes, at: cdStart + 28)
    writeBE32(UInt32(csOffset), into: &bytes, at: cdStart + 32)
    bytes[cdStart + 36] = 32
    bytes[cdStart + 37] = 2
    bytes[cdStart + 39] = 14
    bytes.replaceSubrange((cdStart + 44)..<(cdStart + 48), with: Data("dsc\0".utf8))

    for page in 0..<nCodeSlots {
        let start = page * Int(pageSize)
        let end = min(start + Int(pageSize), Int(csOffset))
        let digest = Data(SHA256.hash(data: bytes[start..<end]))
        let dst = cdStart + Int(hashOff) + page * 32
        bytes.replaceSubrange(dst..<(dst + 32), with: digest)
    }
}

private func writeU32(_ value: UInt32, into data: inout Data, at offset: Int) {
    var le = value.littleEndian
    withUnsafeBytes(of: &le) { data.replaceSubrange(offset..<(offset + 4), with: $0) }
}

private func writeU64(_ value: UInt64, into data: inout Data, at offset: Int) {
    var le = value.littleEndian
    withUnsafeBytes(of: &le) { data.replaceSubrange(offset..<(offset + 8), with: $0) }
}

private func writeBE32(_ value: UInt32, into data: inout Data, at offset: Int) {
    var be = value.bigEndian
    withUnsafeBytes(of: &be) { data.replaceSubrange(offset..<(offset + 4), with: $0) }
}
