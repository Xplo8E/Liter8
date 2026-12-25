import CryptoKit
import Foundation
import XCTest
@testable import Liter8Core

final class DyldSharedCacheA12CameraCapsResolverTests: XCTestCase {
    private let resolver = DyldSharedCacheA12CameraCapsResolver()

    func testResolvesAndAppliesDataAndCodeIdempotently() throws {
        let dataBuilder = SyntheticCameraCapsDataBuilder()
        let dataImage = dataBuilder.buildImage()
        let avfCodeBuilder = SyntheticCameraCapsCodeBuilder(
            installName: "/System/Library/PrivateFrameworks/AVFCapture.framework/AVFCapture",
            baseVA: 0x1A840_0000,
            tableVA: dataBuilder.avfTableVA,
            nameVAs: dataBuilder.avfNameVAs,
            structDestReg: 23
        )
        let cmCodeBuilder = SyntheticCameraCapsCodeBuilder(
            installName: "/System/Library/PrivateFrameworks/CMCapture.framework/CMCapture",
            baseVA: 0x1B040_0000,
            tableVA: dataBuilder.cmTableVA,
            nameVAs: dataBuilder.cmNameVAs,
            structDestReg: 26
        )
        let avfCodeImage = avfCodeBuilder.buildImage()
        let cmCodeImage = cmCodeBuilder.buildImage()

        // 1. Resolve & apply .25.dylddata
        let (dataRecords, relocs) = try resolver.resolveData(in: dataImage)
        XCTAssertEqual(relocs.count, 2)
        XCTAssertEqual(relocs[0].target, .avf)
        XCTAssertEqual(relocs[1].target, .cm)
        XCTAssertEqual(relocs[0].originalEntryCount, 41)
        XCTAssertEqual(relocs[0].newEntryCount, 43)
        XCTAssertEqual(relocs[1].originalEntryCount, 41)
        XCTAssertEqual(relocs[1].newEntryCount, 43)

        let dataApplied = try GuardedPatchApplier.apply(dataRecords, to: dataImage)
        XCTAssertTrue(dataApplied.dispositions.values.allSatisfy { $0 == .applied })
        let patchedData = BinaryImage(data: dataApplied.data)
        try assertAllCodeDirectorySlotsMatch(in: patchedData)

        // Verify slide_info5 chains on both relocated tail pages terminate cleanly and hit original page start.
        for reloc in relocs {
            let chain = try walkSlideInfo5Chain(in: patchedData, mappingFO: 0x4000, pageStartsFO: 0x20000 + 24, pageIndex: reloc.tailPageIndex)
            XCTAssertTrue(chain.contains(Int(reloc.cavePageOffset)))
            XCTAssertTrue(chain.contains(Int(reloc.originalPageStart)))

            // Entry 41 (D321-D331-D331p) and entry 42 (N84-N841) strings and fields.
            let e41StrPtr = try patchedData.readUInt64(at: reloc.newTableFileOffset + 41 * 16)
            let e41StructPtr = try patchedData.readUInt64(at: reloc.newTableFileOffset + 41 * 16 + 8)
            let e42StrPtr = try patchedData.readUInt64(at: reloc.newTableFileOffset + 42 * 16)
            let e42StructPtr = try patchedData.readUInt64(at: reloc.newTableFileOffset + 42 * 16 + 8)

            let e41StrFO = 0x4000 + (0x18000_0000 + (e41StrPtr & 0x3_FFFF_FFFF) - 0x1E00E_4000)
            let e41StructFO = 0x4000 + (0x18000_0000 + (e41StructPtr & 0x3_FFFF_FFFF) - 0x1E00E_4000)
            let e42StrFO = 0x4000 + (0x18000_0000 + (e42StrPtr & 0x3_FFFF_FFFF) - 0x1E00E_4000)
            let e42StructFO = 0x4000 + (0x18000_0000 + (e42StructPtr & 0x3_FFFF_FFFF) - 0x1E00E_4000)

            XCTAssertEqual(try patchedData.bytes(at: e41StrFO, count: 16), Data("D321-D331-D331p\0".utf8))
            XCTAssertEqual(try patchedData.bytes(at: e42StrFO, count: 9), Data("N84-N841\0".utf8))

            // Authentic D331p traits (dual Wide+Tele, NO Ultra Wide, NO audio zoom).
            XCTAssertEqual(try patchedData.bytes(at: e41StructFO + 0x00D, count: 1), Data([1])) // BravoCamera
            XCTAssertEqual(try patchedData.bytes(at: e41StructFO + 0x00E, count: 1), Data([1])) // BravoPortrait
            XCTAssertEqual(try patchedData.bytes(at: e41StructFO + 0x082, count: 1), Data([1])) // RearTelephoto
            XCTAssertEqual(try patchedData.bytes(at: e41StructFO + 0x0D4, count: 4), Data([0x00, 0x00, 0x00, 0x40])) // WtoT = 2.0
            XCTAssertEqual(try patchedData.bytes(at: e41StructFO + 0x077, count: 1), Data([0])) // NO SuperWide
            XCTAssertEqual(try patchedData.bytes(at: e41StructFO + 0x04A, count: 1), Data([0])) // NO WideBravo
            XCTAssertEqual(try patchedData.bytes(at: e41StructFO + 0x00A, count: 1), Data([0])) // NO AudioZoom
            XCTAssertEqual(try patchedData.bytes(at: e41StructFO + 0x025, count: 1), Data([1])) // HDREV0 = 1

            // Authentic N841 traits (single cam, single-cam Portrait, NO Bravo).
            XCTAssertEqual(try patchedData.bytes(at: e42StructFO + 0x006, count: 1), Data([0])) // HasAggregateCamera = 0
            XCTAssertEqual(try patchedData.bytes(at: e42StructFO + 0x03A, count: 1), Data([1])) // SingleCameraPortrait = 1

            // Release version pointer resolves to "iOS 12.0".
            let verPtr = try patchedData.readUInt64(at: e41StructFO + 0x220)
            let verFO = 0x4000 + (0x18000_0000 + (verPtr & 0x3_FFFF_FFFF) - 0x1E00E_4000)
            XCTAssertEqual(try patchedData.bytes(at: verFO, count: 9), Data("iOS 12.0\0".utf8))
        }

        // Re-resolve & re-apply .25.dylddata must be byte-identical and alreadyApplied.
        let (reDataRecords, reRelocs) = try resolver.resolveData(in: patchedData)
        XCTAssertEqual(reRelocs, relocs)
        XCTAssertEqual(reDataRecords, dataRecords)
        let reDataApplied = try GuardedPatchApplier.apply(reDataRecords, to: patchedData)
        XCTAssertEqual(reDataApplied.data, dataApplied.data)
        XCTAssertTrue(reDataApplied.dispositions.values.allSatisfy { $0 == .alreadyApplied })

        // 2. Resolve & apply .11 (AVFCapture) and .13 (CMCapture) against both clean and patched .25.dylddata.
        for (target, codeImage, dataSrc) in [
            (DyldSharedCacheA12CameraCapsResolver.Target.avf, avfCodeImage, dataImage),
            (DyldSharedCacheA12CameraCapsResolver.Target.cm, cmCodeImage, patchedData),
        ] {
            let codeRecords = try resolver.resolveCode(in: codeImage, dataImage: dataSrc, target: target)
            XCTAssertEqual(codeRecords.count, 2) // 12-byte table ref + 1 CS page hash
            let codeApplied = try GuardedPatchApplier.apply(codeRecords, to: codeImage)
            XCTAssertTrue(codeApplied.dispositions.values.allSatisfy { $0 == .applied })
            let patchedCode = BinaryImage(data: codeApplied.data)
            try assertAllCodeDirectorySlotsMatch(in: patchedCode)

            // Re-resolve & re-apply idempotent.
            let reCodeRecords = try resolver.resolveCode(in: patchedCode, dataImage: patchedData, target: target)
            XCTAssertEqual(reCodeRecords, codeRecords)
            let reCodeApplied = try GuardedPatchApplier.apply(reCodeRecords, to: patchedCode)
            XCTAssertEqual(reCodeApplied.data, codeApplied.data)
            XCTAssertTrue(reCodeApplied.dispositions.values.allSatisfy { $0 == .alreadyApplied })
        }
    }

    func testFailsClosedOnCorruptPreimageMixedStateMissingCaveDuplicateLoopAndSymlinkSibling() throws {
        // 1. Corrupt N104 field causes missing table anchor (never silently patches).
        var badN104 = SyntheticCameraCapsDataBuilder()
        badN104.corruptN104Bravo = true
        XCTAssertThrowsError(try resolver.resolveData(in: badN104.buildImage())) { error in
            guard case PatchfinderError.missingAnchor = error else {
                XCTFail("expected missingAnchor, got \(error)")
                return
            }
        }

        // 2. Only one table present -> ambiguousAnchor (expected 2).
        var singleTable = SyntheticCameraCapsDataBuilder()
        singleTable.includeCMTable = false
        XCTAssertThrowsError(try resolver.resolveData(in: singleTable.buildImage())) { error in
            guard case PatchfinderError.ambiguousAnchor(_, count: 1) = error else {
                XCTFail("expected ambiguousAnchor(1), got \(error)")
                return
            }
        }

        // 3. Non-zero byte in tail cave -> missingAnchor.
        var dirtyCave = SyntheticCameraCapsDataBuilder()
        dirtyCave.dirtyAVFCave = true
        XCTAssertThrowsError(try resolver.resolveData(in: dirtyCave.buildImage())) { error in
            guard case PatchfinderError.missingAnchor = error else {
                XCTFail("expected missingAnchor, got \(error)")
                return
            }
        }

        // 4. Mixed state (AVF patched, CM clean) -> invalidFixture.
        let baseData = SyntheticCameraCapsDataBuilder()
        let cleanDataImg = baseData.buildImage()
        let (allDataRecs, _) = try resolver.resolveData(in: cleanDataImg)
        let onlyAVF = allDataRecs.filter { $0.id.hasPrefix("dsc.camera-caps.avf.") }
        var mixedBytes = cleanDataImg.data
        for rec in onlyAVF {
            mixedBytes.replaceSubrange(
                Int(rec.offset)..<(Int(rec.offset) + rec.replacementBytes.count),
                with: rec.replacementBytes
            )
        }
        try recomputeCodeDirectory(in: &mixedBytes)
        XCTAssertThrowsError(try resolver.resolveData(in: BinaryImage(data: mixedBytes))) { error in
            guard case PatchfinderError.invalidFixture = error else {
                XCTFail("expected invalidFixture on mixed state, got \(error)")
                return
            }
        }

        // 5. Stale CS_CodeDirectory hash on a touched page (AVF tail page) -> preimageMismatch.
        var staleCS = cleanDataImg.data
        let (_, baseRelocs) = try resolver.resolveData(in: cleanDataImg)
        let touchedPage = Int(baseRelocs[0].newTableFileOffset / 0x4000)
        let cdSlotOff = try DyldSharedCacheLayout(image: cleanDataImg).codeDirectory.codeSlotOffset(forPage: touchedPage)
        staleCS[Int(cdSlotOff)] ^= 0xFF
        XCTAssertThrowsError(try resolver.resolveData(in: BinaryImage(data: staleCS))) { error in
            guard case PatchfinderError.preimageMismatch = error else {
                XCTFail("expected preimageMismatch, got \(error)")
                return
            }
        }

        // 5b. Corrupted already-applied cave must fail closed instead of relocating a second copy.
        let appliedData = try GuardedPatchApplier.apply(allDataRecs, to: cleanDataImg)
        var corruptCave = appliedData.data
        corruptCave[Int(baseRelocs[0].newTableFileOffset + 0x2E0 + 0x00D)] ^= 0x01
        try recomputeCodeDirectory(in: &corruptCave)
        XCTAssertThrowsError(try resolver.resolveData(in: BinaryImage(data: corruptCave))) { error in
            guard case PatchfinderError.invalidFixture = error else {
                XCTFail("expected invalidFixture on corrupted applied cave, got \(error)")
                return
            }
        }

        // 6. Duplicate loop site in .11 -> ambiguousAnchor(2).
        let dupCode = SyntheticCameraCapsCodeBuilder(
            installName: "/System/Library/PrivateFrameworks/AVFCapture.framework/AVFCapture",
            baseVA: 0x1A840_0000,
            tableVA: baseData.avfTableVA,
            nameVAs: baseData.avfNameVAs,
            structDestReg: 23,
            duplicateLoop: true
        ).buildImage()
        XCTAssertThrowsError(try resolver.resolveCode(in: dupCode, dataImage: cleanDataImg, target: .avf)) { error in
            guard case PatchfinderError.ambiguousAnchor(_, count: 2) = error else {
                XCTFail("expected ambiguousAnchor(2), got \(error)")
                return
            }
        }

        // 7. Wrong model string at table[0].nameVA -> preimageMismatch.
        let wrongStrCode = SyntheticCameraCapsCodeBuilder(
            installName: "/System/Library/PrivateFrameworks/AVFCapture.framework/AVFCapture",
            baseVA: 0x1A840_0000,
            tableVA: baseData.avfTableVA,
            nameVAs: baseData.avfNameVAs,
            structDestReg: 23,
            firstModelString: "D999"
        ).buildImage()
        XCTAssertThrowsError(try resolver.resolveCode(in: wrongStrCode, dataImage: cleanDataImg, target: .avf)) { error in
            guard case PatchfinderError.preimageMismatch = error else {
                XCTFail("expected preimageMismatch, got \(error)")
                return
            }
        }

        // 8. resolveCode rejects target == .data.
        XCTAssertThrowsError(try resolver.resolveCode(in: wrongStrCode, dataImage: cleanDataImg, target: .data))

        // 9. resolveCode(siblingOf:) rejects symlinked sibling .25.dylddata.
        let tmpDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("l8-camcaps-test-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }
        let realTarget = tmpDir.appendingPathComponent("real-data")
        try cleanDataImg.data.write(to: realTarget)
        let symSibling = tmpDir.appendingPathComponent(DyldSharedCacheA12CameraCapsResolver.dataSubcacheFilename)
        try FileManager.default.createSymbolicLink(at: symSibling, withDestinationURL: realTarget)
        let codeURL = tmpDir.appendingPathComponent("dyld_shared_cache_arm64e.11")
        let validCode = SyntheticCameraCapsCodeBuilder(
            installName: "/System/Library/PrivateFrameworks/AVFCapture.framework/AVFCapture",
            baseVA: 0x1A840_0000,
            tableVA: baseData.avfTableVA,
            nameVAs: baseData.avfNameVAs,
            structDestReg: 23
        ).buildImage()
        try validCode.data.write(to: codeURL)
        XCTAssertThrowsError(try DyldSharedCacheA12CameraCapsResolver.resolveCode(in: validCode, siblingOf: codeURL, target: .avf))
    }

    func testReal24B156DyldSharedCacheWhenProvided() throws {
        guard let dyldDir = ProcessInfo.processInfo.environment["LITER8_REAL_24B156_DYLD_DIR"],
              !dyldDir.isEmpty
        else {
            throw XCTSkip("LITER8_REAL_24B156_DYLD_DIR not set")
        }
        let dirURL = URL(fileURLWithPath: dyldDir)
        let dataURL = dirURL.appendingPathComponent("dyld_shared_cache_arm64e.25.dylddata")
        let avfURL = dirURL.appendingPathComponent("dyld_shared_cache_arm64e.11")
        let cmURL = dirURL.appendingPathComponent("dyld_shared_cache_arm64e.13")

        let dataImage = try BinaryImage(contentsOf: dataURL)
        let (dataRecords, relocs) = try resolver.resolveData(in: dataImage)
        XCTAssertEqual(relocs.count, 2)
        XCTAssertEqual(relocs[0].target, .avf)
        XCTAssertEqual(relocs[1].target, .cm)

        // Verify authentic 22H390-derived D331p and N841 scalar SHA-256 digests.
        for reloc in relocs {
            let caveRec = try XCTUnwrap(dataRecords.first { $0.id == "dsc.camera-caps.\(reloc.target.rawValue).cave" })
            let d331Scalar = caveRec.replacementBytes[0x2E0..<(0x2E0 + 0x220)]
            let n841Scalar = caveRec.replacementBytes[0x508..<(0x508 + 0x220)]
            XCTAssertEqual(sha256Hex(d331Scalar), "4e43714995362d29ff08bbd5fc431c847ca64e0c504af8b6ee855d826f71546a")
            XCTAssertEqual(sha256Hex(n841Scalar), "e9978ed7b686a8c68b0589312081197b12a530452a56d14ba0331edfdb2f4c4d")
        }

        // Apply in memory (never mutating mounted DMG) and verify slide chains, CS slots, and idempotency.
        let patchedDataRes = try GuardedPatchApplier.apply(dataRecords, to: dataImage)
        let patchedData = BinaryImage(data: patchedDataRes.data)
        for reloc in relocs {
            let chain = try walkSlideInfo5Chain(in: patchedData, mappingFO: 0x4000, pageStartsFO: 0xD9E9554 + 24, pageIndex: reloc.tailPageIndex)
            XCTAssertTrue(chain.contains(Int(reloc.cavePageOffset)))
            XCTAssertTrue(chain.contains(Int(reloc.originalPageStart)))
            XCTAssertLessThan(chain.last ?? 0x4000, 0x4000)
        }
        let cd = try DyldSharedCacheLayout(image: patchedData).codeDirectory
        for csRec in dataRecords where csRec.id.hasPrefix("dsc.codesignature.page-") {
            let pg = try XCTUnwrap(Int(csRec.id.replacingOccurrences(of: "dsc.codesignature.page-", with: "")))
            let start = UInt64(pg) * cd.pageSize
            let end = min(start + cd.pageSize, cd.codeLimit)
            let digest = Data(SHA256.hash(data: try patchedData.bytes(at: start, count: Int(end - start))))
            XCTAssertEqual(try patchedData.bytes(at: cd.codeSlotOffset(forPage: pg), count: Int(cd.hashSize)), digest)
        }
        let (reDataRecords, reRelocs) = try resolver.resolveData(in: patchedData)
        XCTAssertEqual(reRelocs, relocs)
        XCTAssertEqual(reDataRecords, dataRecords)
        let reDataApplied = try GuardedPatchApplier.apply(reDataRecords, to: patchedData)
        XCTAssertEqual(reDataApplied.data, patchedDataRes.data)

        // Verify both .11 (AVFCapture) and .13 (CMCapture) cleanly + idempotently.
        for (target, codeURL) in [(DyldSharedCacheA12CameraCapsResolver.Target.avf, avfURL), (.cm, cmURL)] {
            let codeImage = try BinaryImage(contentsOf: codeURL)
            let codeRecords = try DyldSharedCacheA12CameraCapsResolver.resolveCode(
                in: codeImage,
                siblingOf: codeURL,
                target: target
            )
            XCTAssertEqual(codeRecords.count, 2)
            let patchedCodeRes = try GuardedPatchApplier.apply(codeRecords, to: codeImage)
            let patchedCode = BinaryImage(data: patchedCodeRes.data)
            let reCodeRecords = try resolver.resolveCode(in: patchedCode, dataImage: patchedData, target: target)
            XCTAssertEqual(reCodeRecords, codeRecords)
            let reCodeApplied = try GuardedPatchApplier.apply(reCodeRecords, to: patchedCode)
            XCTAssertEqual(reCodeApplied.data, patchedCodeRes.data)
        }
    }

    // MARK: - Helpers

    private func sha256Hex<D: DataProtocol>(_ data: D) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    private func walkSlideInfo5Chain(
        in image: BinaryImage,
        mappingFO: UInt64,
        pageStartsFO: UInt64,
        pageIndex: Int
    ) throws -> [Int] {
        let rawStart = try image.bytes(at: pageStartsFO + UInt64(pageIndex * 2), count: 2)
        var cur = Int(rawStart[0]) | (Int(rawStart[1]) << 8)
        let pgFO = mappingFO + UInt64(pageIndex) * 0x4000
        var visited: [Int] = []
        while cur < 0x4000 {
            visited.append(cur)
            let q = try image.readUInt64(at: pgFO + UInt64(cur))
            let next = Int((q >> 52) & 0x7FF)
            if next == 0 { break }
            cur += next * 8
        }
        return visited
    }
}

// MARK: - Synthetic Builders

private struct SyntheticCameraCapsDataBuilder {
    static let valueAdd: UInt64 = 0x18000_0000
    static let mappingVA: UInt64 = 0x1E00E_4000
    static let mappingFO: UInt64 = 0x4000
    static let pageSize: UInt64 = 0x4000
    static let pageCount = 8 // pages 0..7
    static let mappingSize: UInt64 = pageSize * UInt64(pageCount) // 0x20000
    static let slideInfoFO: UInt64 = 0x20000
    static let csOffset: UInt64 = 0x24000

    let avfTableVA: UInt64 = mappingVA + 0x0000 + 0x18
    let cmTableVA: UInt64 = mappingVA + 0x10000 + 0x18
    let avfNameVAs: [UInt64] = [0x1AE28_6F19, 0x1AE28_6F20, 0x1AE28_6F30]
    let cmNameVAs: [UInt64] = [0x1B12A_35BE, 0x1B12A_35D0, 0x1B12A_35E0]

    var includeCMTable = true
    var corruptN104Bravo = false
    var dirtyAVFCave = false

    func buildImage() -> BinaryImage {
        let totalSize = Int(Self.csOffset + 0x4000)
        var bytes = Data(repeating: 0, count: totalSize)

        // Header magic and mapping tables (mappingOffset=0x180 avoids overlapping 0x138).
        bytes.replaceSubrange(0..<16, with: Data("dyld_v1  arm64e\0".utf8))
        writeU32(0x180, into: &bytes, at: 0x10)
        writeU32(2, into: &bytes, at: 0x14)
        writeU64(Self.csOffset, into: &bytes, at: 0x28)
        writeU64(0x4000, into: &bytes, at: 0x30)
        writeU32(0x200, into: &bytes, at: 0x138)
        writeU32(2, into: &bytes, at: 0x13C)

        writeU64(0x1E00E_0000, into: &bytes, at: 0x180)
        writeU64(0x4000, into: &bytes, at: 0x188)
        writeU64(0, into: &bytes, at: 0x190)
        writeU32(1, into: &bytes, at: 0x198)
        writeU32(1, into: &bytes, at: 0x19C)
        writeU64(Self.mappingVA, into: &bytes, at: 0x1A0)
        writeU64(Self.mappingSize, into: &bytes, at: 0x1A8)
        writeU64(Self.mappingFO, into: &bytes, at: 0x1B0)
        writeU32(3, into: &bytes, at: 0x1B8)
        writeU32(3, into: &bytes, at: 0x1BC)

        // mappingWithSlide[0] (header) and [1] (DATA_CONST with slide_info5, flags=0x4)
        writeU64(0x1E00E_0000, into: &bytes, at: 0x200)
        writeU64(0x4000, into: &bytes, at: 0x208)
        writeU64(0, into: &bytes, at: 0x210)
        writeU64(0, into: &bytes, at: 0x218)
        writeU64(0, into: &bytes, at: 0x220)
        writeU64(0, into: &bytes, at: 0x228)
        writeU32(1, into: &bytes, at: 0x230)
        writeU32(1, into: &bytes, at: 0x234)

        writeU64(Self.mappingVA, into: &bytes, at: 0x238)
        writeU64(Self.mappingSize, into: &bytes, at: 0x240)
        writeU64(Self.mappingFO, into: &bytes, at: 0x248)
        writeU64(Self.slideInfoFO, into: &bytes, at: 0x250)
        writeU64(0x100, into: &bytes, at: 0x258)
        writeU64(0x4, into: &bytes, at: 0x260)
        writeU32(3, into: &bytes, at: 0x268)
        writeU32(3, into: &bytes, at: 0x26C)

        // slide_info5 header
        writeU32(5, into: &bytes, at: Int(Self.slideInfoFO))
        writeU32(UInt32(Self.pageSize), into: &bytes, at: Int(Self.slideInfoFO + 4))
        writeU32(UInt32(Self.pageCount), into: &bytes, at: Int(Self.slideInfoFO + 8))
        writeU32(0, into: &bytes, at: Int(Self.slideInfoFO + 12))
        writeU64(Self.valueAdd, into: &bytes, at: Int(Self.slideInfoFO + 16))
        // page_starts: 0=AVF table, 1=AVF structs, 2=AVF tail (st=0x2800), 3=unused,
        //              4=CM table, 5=CM structs, 6=CM tail (st=0x2400), 7=unused
        let pageStarts: [UInt16] = [0x0018, 0xFFFF, 0x2800, 0xFFFF, 0x0018, 0xFFFF, 0x2400, 0xFFFF]
        for (idx, st) in pageStarts.enumerated() {
            writeU16(st, into: &bytes, at: Int(Self.slideInfoFO + 24) + idx * 2)
        }

        // Write AVF table (page 0) + structs (page 1) + tail chain anchor (page 2 @ 0x2800)
        writeTable(into: &bytes, tablePage: 0, structPage: 1, nameVAs: avfNameVAs)
        writeU64(encPtr(0x1AE28_C000, nextBytes: 0), into: &bytes, at: Int(Self.mappingFO + 2 * Self.pageSize + 0x2800))
        if dirtyAVFCave {
            bytes[Int(Self.mappingFO + 2 * Self.pageSize + 0x2800 - 0x10)] = 0xAA
        }

        // Write CM table (page 4) + structs (page 5) + tail chain anchor (page 6 @ 0x2400)
        if includeCMTable {
            writeTable(into: &bytes, tablePage: 4, structPage: 5, nameVAs: cmNameVAs)
            writeU64(encPtr(0x1B12C_0000, nextBytes: 0), into: &bytes, at: Int(Self.mappingFO + 6 * Self.pageSize + 0x2400))
        }

        try! recomputeCodeDirectory(in: &bytes, csOffset: Self.csOffset)
        return BinaryImage(data: bytes)
    }

    private func writeTable(into bytes: inout Data, tablePage: Int, structPage: Int, nameVAs: [UInt64]) {
        let n104VA = Self.mappingVA + UInt64(structPage) * Self.pageSize
        let d431VA = n104VA + 0x228
        let tableBaseFO = Int(Self.mappingFO) + tablePage * Int(Self.pageSize) + 0x18

        // Build valid N104 and D421-D431 structs.
        var n104 = Data(repeating: 0, count: 0x228)
        n104[0x000] = 1
        for ov in DyldSharedCacheA12CameraCapsResolver.d331Overrides {
            n104.replaceSubrange(ov.offset..<(ov.offset + ov.expectedN104.count), with: ov.expectedN104)
        }
        for ov in DyldSharedCacheA12CameraCapsResolver.n841Overrides {
            n104.replaceSubrange(ov.offset..<(ov.offset + ov.expectedN104.count), with: ov.expectedN104)
        }
        if corruptN104Bravo {
            n104[0x00D] = 1
        }
        var d431 = n104
        d431[0x00D] = 1
        d431[0x00E] = 1
        d431[0x082] = 1
        d431.replaceSubrange(0x0D4..<0x0D8, with: [0x00, 0x00, 0x00, 0x40])
        d431.replaceSubrange(0x0D8..<0x0E0, with: [0xD0, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
        d431.replaceSubrange(0x0E0..<0x0E8, with: [0xB0, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])

        let n104FO = Int(Self.mappingFO) + structPage * Int(Self.pageSize)
        bytes.replaceSubrange(n104FO..<(n104FO + 0x228), with: n104)
        bytes.replaceSubrange((n104FO + 0x228)..<(n104FO + 0x450), with: d431)

        for i in 0..<41 {
            let nVA = i < nameVAs.count ? nameVAs[i] : (nameVAs[0] + UInt64(i * 0x10))
            let sVA = (i == 0) ? n104VA : (i == 1 ? d431VA : (n104VA + 0x450))
            writeU64(encPtr(nVA, nextBytes: 8), into: &bytes, at: tableBaseFO + i * 16)
            let lastNext: UInt64 = (i == 40) ? 0 : 8
            writeU64(encPtr(sVA, nextBytes: lastNext), into: &bytes, at: tableBaseFO + i * 16 + 8)
        }
    }

    private func encPtr(_ targetVA: UInt64, nextBytes: UInt64) -> UInt64 {
        (targetVA - Self.valueAdd) | ((nextBytes / 8) << 52)
    }
}

private struct SyntheticCameraCapsCodeBuilder {
    let installName: String
    let baseVA: UInt64
    let tableVA: UInt64
    let nameVAs: [UInt64]
    let structDestReg: UInt32
    var duplicateLoop = false
    var firstModelString = "N104"

    func buildImage() -> BinaryImage {
        let csOffset: UInt64 = 0x10000
        var bytes = Data(repeating: 0, count: Int(csOffset + 0x4000))

        bytes.replaceSubrange(0..<16, with: Data("dyld_v1  arm64e\0".utf8))
        writeU32(0x100, into: &bytes, at: 0x10)
        writeU32(1, into: &bytes, at: 0x14)
        writeU64(csOffset, into: &bytes, at: 0x28)
        writeU64(0x4000, into: &bytes, at: 0x30)

        // Single RX mapping starting at baseVA, size 0x10000 (covers both Mach-O and nameVAs? Map second for nameVAs!)
        let namePage = nameVAs[0] & ~UInt64(0xFFF)
        let nameBaseOff = Int(0x8000)
        let machOFO = 0x4000
        let textVA = namePage - 0x4000 + 0x200
        let textFO = nameBaseOff - 0x4000 + 0x200
        let mappingStartVA = textVA - 0x200
        let mappingFO: UInt64 = 0x4000

        // Rebuild cleanly with RX mapping covering textFO (0x4200) and name strings (0x8000+).
        writeU64(mappingStartVA, into: &bytes, at: 0x100)
        writeU64(0xC000, into: &bytes, at: 0x108)
        writeU64(mappingFO, into: &bytes, at: 0x110)
        writeU32(5, into: &bytes, at: 0x118)
        writeU32(5, into: &bytes, at: 0x11C)

        // Embedded MH_DYLIB header at 0x4000
        writeU32(0xFEED_FACF, into: &bytes, at: machOFO)
        writeU32(0x0100_000C, into: &bytes, at: machOFO + 4)
        writeU32(6, into: &bytes, at: machOFO + 12) // MH_DYLIB
        writeU32(2, into: &bytes, at: machOFO + 16) // ncmds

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
        writeU64(mappingStartVA, into: &bytes, at: cmdOff + 24)
        writeU64(0xC000, into: &bytes, at: cmdOff + 32)
        writeU32(1, into: &bytes, at: cmdOff + 64) // nsects
        let secOff = cmdOff + 72
        bytes.replaceSubrange(secOff..<(secOff + 6), with: Data("__text".utf8))
        bytes.replaceSubrange((secOff + 16)..<(secOff + 22), with: Data("__TEXT".utf8))
        writeU64(textVA, into: &bytes, at: secOff + 32)
        writeU64(0x1000, into: &bytes, at: secOff + 40)

        // Write model strings at nameVAs inside the RX mapping.
        let strings = [firstModelString, "D421-D431", "D79"]
        for (va, s) in zip(nameVAs, strings) {
            let fo = Int(mappingFO + (va - mappingStartVA))
            let raw = Data((s + "\0").utf8)
            bytes.replaceSubrange(fo..<(fo + raw.count), with: raw)
        }

        // Write loop sequence at textFO (0x4200) and optionally duplicate at textFO + 0x100.
        writeLoop(into: &bytes, fileOffset: textFO, pc: textVA)
        if duplicateLoop {
            writeLoop(into: &bytes, fileOffset: textFO + 0x100, pc: textVA + 0x100)
        }

        try! recomputeCodeDirectory(in: &bytes, csOffset: csOffset)
        return BinaryImage(data: bytes)
    }

    private func writeLoop(into bytes: inout Data, fileOffset: Int, pc: UInt64) {
        let delta = Int64(tableVA & ~UInt64(0xFFF)) - Int64(pc & ~UInt64(0xFFF))
        let pages = delta >> 12
        let imm = UInt32(bitPattern: Int32(pages)) & 0x1F_FFFF
        let adrpX19 = 0x9000_0000 | ((imm & 3) << 29) | (((imm >> 2) & 0x7_FFFF) << 5) | 19
        let addX19 = 0x9100_0000 | (UInt32(tableVA & 0xFFF) << 10) | (19 << 5) | 19
        let words: [UInt32] = [
            adrpX19,
            addX19,
            0x5280_053C, // mov w28, #41
            0x9000_0019, // adrp x25, ...
            0xAA13_03FB, // mov x27, x19
            0x9000_0018, // adrp x24, ...
            0x9100_0318, // add x24, x24, #0
            0xD37C_EF48, // lsl x8, x26, #4
            0xF940_0320, // ldr x0, [x25, #0]
            0xF868_6A62, // ldr x2, [x19, x8]
            0x9400_0010, // bl
            0xAA18_03E2, // mov x2, x24
            0x9400_0010, // bl
            0xAA17_03E2, // mov x2, x23
            0x9400_0010, // bl
            0x3500_00C0, // cbnz w0, +0x18
            0x9100_075A, // add x26, x26, #1
            0x9100_437B, // add x27, x27, #0x10
            0xF100_079C, // subs x28, x28, #1
            0x5400_0100, // b.eq
            0x17FF_FFF3, // b -0x34
            0xF940_0760 | (structDestReg & 0x1F), // ldr xR, [x27, #8]
            0xB400_0100 | (structDestReg & 0x1F), // cbz xR, ...
        ]
        for (i, w) in words.enumerated() {
            writeU32(w, into: &bytes, at: fileOffset + i * 4)
        }
    }
}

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

private func recomputeCodeDirectory(in bytes: inout Data, csOffset: UInt64 = SyntheticCameraCapsDataBuilder.csOffset) throws {
    let pageSize: UInt64 = 0x4000
    let nCodeSlots = Int((csOffset + pageSize - 1) / pageSize)
    let cdStart = Int(csOffset) + 20 // superblob header (12) + 1 blob index (8)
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
    writeBE32(0x2, into: &bytes, at: cdStart + 12) // CS_ADHOC
    writeBE32(hashOff, into: &bytes, at: cdStart + 16)
    writeBE32(44, into: &bytes, at: cdStart + 20)
    writeBE32(0, into: &bytes, at: cdStart + 24)
    writeBE32(UInt32(nCodeSlots), into: &bytes, at: cdStart + 28)
    writeBE32(UInt32(csOffset), into: &bytes, at: cdStart + 32)
    bytes[cdStart + 36] = 32 // hashSize
    bytes[cdStart + 37] = 2  // SHA-256
    bytes[cdStart + 39] = 14 // 16 KiB pages
    bytes.replaceSubrange((cdStart + 44)..<(cdStart + 48), with: Data("dsc\0".utf8))

    for pg in 0..<nCodeSlots {
        let s = pg * Int(pageSize)
        let e = min(s + Int(pageSize), Int(csOffset))
        let digest = Data(SHA256.hash(data: bytes[s..<e]))
        let dst = cdStart + Int(hashOff) + pg * 32
        bytes.replaceSubrange(dst..<(dst + 32), with: digest)
    }
}

private func writeU16(_ value: UInt16, into data: inout Data, at offset: Int) {
    var le = value.littleEndian
    withUnsafeBytes(of: &le) { data.replaceSubrange(offset..<(offset + 2), with: $0) }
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
