import CryptoKit
import Foundation
import XCTest
@testable import Liter8Core

final class DyldSharedCacheSplashBoardProtClassResolverTests: XCTestCase {
    private static let real24B156Subcache69Path =
        "/Users/tretrauit/Documents/code/firmware-research/work-d331pap-hybrid27/hybrid-bundle/preboot-stage/Cryptexes/OS/System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64e.69"

    func testResolvesAndAppliesIdempotentlyWithCodeSignatureVerification() throws {
        let builder = SyntheticSplashBoardDSCBuilder()
        let image = builder.buildImage()
        let resolver = DyldSharedCacheSplashBoardProtClassResolver()

        let records = try resolver.resolve(in: image)
        let dataRecords = records.filter { $0.id == "dsc.splashboard.save-data-protclass" }
        let csRecords = records.filter { $0.id.hasPrefix("dsc.codesignature.page-") }

        XCTAssertEqual(dataRecords.count, 1)
        XCTAssertEqual(csRecords.count, 1)
        XCTAssertEqual(records.count, 2)
        XCTAssertEqual(dataRecords[0].offset, builder.patchOffset)
        XCTAssertEqual(dataRecords[0].originalBytes, wordsData([0x5280_0048, 0x9A88_0508]))
        XCTAssertEqual(dataRecords[0].replacementBytes, wordsData([0x5280_0068, 0xD503_201F]))
        XCTAssertEqual(csRecords[0].id, "dsc.codesignature.page-1")

        let applied = try GuardedPatchApplier.apply(records, to: image)
        XCTAssertTrue(applied.dispositions.values.allSatisfy { $0 == .applied })

        let patchedImage = BinaryImage(data: applied.data)
        try assertAllCodeDirectorySlotsMatch(in: patchedImage)

        // Neighboring instructions (ands x26, x0, #6 and str x8, [sp]) stay intact.
        XCTAssertEqual(try patchedImage.readUInt32(at: builder.patchOffset - 4), 0xF27F_041A)
        XCTAssertEqual(try patchedImage.readUInt32(at: builder.patchOffset + 8), 0xF900_03E8)

        // Re-resolve and re-apply must be idempotent.
        let reresolved = try resolver.resolve(in: patchedImage)
        XCTAssertEqual(reresolved, records)
        let reapplied = try GuardedPatchApplier.apply(reresolved, to: patchedImage)
        XCTAssertEqual(reapplied.data, applied.data)
        XCTAssertTrue(reapplied.dispositions.values.allSatisfy { $0 == .alreadyApplied })
    }

    func testFailsClosedOnMissingDuplicateMixedPreimageAndStaleSignature() throws {
        let resolver = DyldSharedCacheSplashBoardProtClassResolver()

        var wrongName = SyntheticSplashBoardDSCBuilder()
        wrongName.installName = "/System/Library/PrivateFrameworks/Other.framework/Other"
        assertThrows(try resolver.resolve(in: wrongName.buildImage())) { error in
            guard case PatchfinderError.missingAnchor("/System/Library/PrivateFrameworks/SplashBoard.framework/SplashBoard") = error else {
                XCTFail("expected missingAnchor, got \(error)")
                return
            }
        }

        var duplicateDylib = SyntheticSplashBoardDSCBuilder()
        duplicateDylib.duplicateDylib = true
        assertThrows(try resolver.resolve(in: duplicateDylib.buildImage())) { error in
            guard case PatchfinderError.ambiguousAnchor("/System/Library/PrivateFrameworks/SplashBoard.framework/SplashBoard", count: 2) = error else {
                XCTFail("expected ambiguousAnchor, got \(error)")
                return
            }
        }

        var missingLog = SyntheticSplashBoardDSCBuilder()
        missingLog.includeFcntlLogString = false
        assertThrows(try resolver.resolve(in: missingLog.buildImage())) { error in
            guard case PatchfinderError.missingAnchor = error else {
                XCTFail("expected missingAnchor for missing oslog string, got \(error)")
                return
            }
        }

        var duplicateSite = SyntheticSplashBoardDSCBuilder()
        duplicateSite.duplicateSequence = true
        assertThrows(try resolver.resolve(in: duplicateSite.buildImage())) { error in
            guard case PatchfinderError.ambiguousCandidate(_, let offsets) = error, offsets.count == 2 else {
                XCTFail("expected ambiguousCandidate(2), got \(error)")
                return
            }
        }

        var wrongFailCall = SyntheticSplashBoardDSCBuilder()
        wrongFailCall.callColdLogger = false
        assertThrows(try resolver.resolve(in: wrongFailCall.buildImage())) { error in
            guard case PatchfinderError.noCandidate = error else {
                XCTFail("expected noCandidate when fcntl fail block skips cold logger, got \(error)")
                return
            }
        }

        // Mixed half-patched state (`mov w8, #2; nop`) must fail closed.
        var mixedA = SyntheticSplashBoardDSCBuilder()
        mixedA.word0Override = 0x5280_0048
        mixedA.word1Override = 0xD503_201F
        assertThrows(try resolver.resolve(in: mixedA.buildImage())) { error in
            guard case PatchfinderError.preimageMismatch(let id, _, _, _) = error else {
                XCTFail("expected preimageMismatch on mixed state A, got \(error)")
                return
            }
            XCTAssertEqual(id, "dsc.splashboard.save-data-protclass")
        }

        // Mixed half-patched state (`mov w8, #3; cinc x8, x8, ne`) must fail closed.
        var mixedB = SyntheticSplashBoardDSCBuilder()
        mixedB.word0Override = 0x5280_0068
        mixedB.word1Override = 0x9A88_0508
        assertThrows(try resolver.resolve(in: mixedB.buildImage())) { error in
            guard case PatchfinderError.preimageMismatch(let id, _, _, _) = error else {
                XCTFail("expected preimageMismatch on mixed state B, got \(error)")
                return
            }
            XCTAssertEqual(id, "dsc.splashboard.save-data-protclass")
        }

        // Stale CS_CodeDirectory hash after patch must fail closed.
        let builder = SyntheticSplashBoardDSCBuilder()
        let cleanImage = builder.buildImage()
        let cleanRecords = try resolver.resolve(in: cleanImage)
        var staleCS = try GuardedPatchApplier.apply(cleanRecords, to: cleanImage).data
        let csRec = cleanRecords.first { $0.id.hasPrefix("dsc.codesignature.page-") }!
        staleCS.replaceSubrange(Int(csRec.offset)..<(Int(csRec.offset) + 32), with: csRec.originalBytes)
        assertThrows(try resolver.resolve(in: BinaryImage(data: staleCS))) { error in
            guard case PatchfinderError.preimageMismatch(let id, _, _, _) = error else {
                XCTFail("expected preimageMismatch on stale CS slot, got \(error)")
                return
            }
            XCTAssertEqual(id, "dsc.codesignature.page-1")
        }
    }

    func testReal24B156Subcache69() throws {
        let url = URL(fileURLWithPath: Self.real24B156Subcache69Path)
        guard FileManager.default.fileExists(atPath: url.path) else {
            throw XCTSkip("local 24B156 dyld_shared_cache_arm64e.69 is absent")
        }

        let image = try BinaryImage(contentsOf: url)
        let resolver = DyldSharedCacheSplashBoardProtClassResolver()
        let records = try resolver.resolve(in: image)

        let dataRecords = records.filter { $0.id == "dsc.splashboard.save-data-protclass" }
        let csRecords = records.filter { $0.id.hasPrefix("dsc.codesignature.page-") }
        XCTAssertEqual(records.count, 2)
        XCTAssertEqual(dataRecords.count, 1)
        XCTAssertEqual(csRecords.count, 1)
        XCTAssertEqual(dataRecords[0].offset, 0x3E6_DA6C)
        XCTAssertEqual(dataRecords[0].originalBytes, wordsData([0x5280_0048, 0x9A88_0508]))
        XCTAssertEqual(dataRecords[0].replacementBytes, wordsData([0x5280_0068, 0xD503_201F]))

        // Verify in-memory apply + CS_CodeDirectory integrity + idempotency without mutating disk.
        let applied = try GuardedPatchApplier.apply(records, to: image)
        let allApplied = applied.dispositions.values.allSatisfy { $0 == .applied }
        let allAlreadyApplied = applied.dispositions.values.allSatisfy { $0 == .alreadyApplied }
        XCTAssertTrue(allApplied || allAlreadyApplied)

        let patchedImage = BinaryImage(data: applied.data)
        try assertAllCodeDirectorySlotsMatch(in: patchedImage)

        let reresolved = try resolver.resolve(in: patchedImage)
        XCTAssertEqual(reresolved, records)
        let reapplied = try GuardedPatchApplier.apply(reresolved, to: patchedImage)
        XCTAssertEqual(reapplied.data, applied.data)
        XCTAssertTrue(reapplied.dispositions.values.allSatisfy { $0 == .alreadyApplied })
    }

    // MARK: - Helpers

    private func assertAllCodeDirectorySlotsMatch(in image: BinaryImage) throws {
        let layout = try DyldSharedCacheLayout(image: image)
        let cd = layout.codeDirectory
        for pageIndex in 0..<Int(cd.nCodeSlots) {
            let pageStart = UInt64(pageIndex) * cd.pageSize
            let pageEnd = min(pageStart + cd.pageSize, cd.codeLimit)
            let pageBytes = try image.bytes(at: pageStart, count: Int(pageEnd - pageStart))
            let actual = Data(SHA256.hash(data: pageBytes))
            let slotOffset = try cd.codeSlotOffset(forPage: pageIndex)
            let stored = try image.bytes(at: slotOffset, count: Int(cd.hashSize))
            if actual != stored {
                XCTFail("CS_CodeDirectory SHA-256 mismatch at page \(pageIndex) (slot \(slotOffset.hex))")
                return
            }
        }
    }

    private func wordsData(_ words: [UInt32]) -> Data {
        var data = Data()
        for w in words {
            var le = w.littleEndian
            withUnsafeBytes(of: &le) { data.append(contentsOf: $0) }
        }
        return data
    }

    private func assertThrows<T>(
        _ expression: @autoclosure () throws -> T,
        file: StaticString = #filePath,
        line: UInt = #line,
        verify: (Error) -> Void
    ) {
        do {
            _ = try expression()
            XCTFail("expected error", file: file, line: line)
        } catch {
            verify(error)
        }
    }
}

// MARK: - Synthetic SplashBoard DSC Builder

private struct SyntheticSplashBoardDSCBuilder {
    var installName = "/System/Library/PrivateFrameworks/SplashBoard.framework/SplashBoard"
    var duplicateDylib = false
    var includeFcntlLogString = true
    var duplicateSequence = false
    var callColdLogger = true
    var word0Override: UInt32?
    var word1Override: UInt32?

    let baseVA: UInt64 = 0x2B040_0000
    let mappingOffset: UInt64 = 0x238
    let headerOffset: UInt64 = 0x4000         // Page 1
    let textOffset: UInt64 = 0x4800           // Page 1
    let oslogOffset: UInt64 = 0x8000          // Page 2
    let codeSignatureOffset: UInt64 = 0xC000  // 3 pages (0..2)

    var patchOffset: UInt64 { textOffset + 0x24 }

    func buildImage() -> BinaryImage {
        let csAreaSize: UInt64 = 0x1000
        var data = Data(count: Int(codeSignatureOffset + csAreaSize))

        data.replaceSubrange(0..<16, with: Data("dyld_v1  arm64e\0".utf8))
        writeUInt32(&data, at: 0x10, UInt32(mappingOffset))
        writeUInt32(&data, at: 0x14, 1)
        writeUInt64(&data, at: 0x28, codeSignatureOffset)
        writeUInt64(&data, at: 0x30, csAreaSize)

        writeUInt64(&data, at: mappingOffset, baseVA)
        writeUInt64(&data, at: mappingOffset + 8, codeSignatureOffset)
        writeUInt64(&data, at: mappingOffset + 16, 0)
        writeUInt32(&data, at: mappingOffset + 24, 5)
        writeUInt32(&data, at: mappingOffset + 28, 5)

        let textSize: UInt64 = 0x1000
        let oslogSize: UInt64 = 0x200
        writeDylib(
            into: &data,
            headerOffset: headerOffset,
            installName: installName,
            textVA: baseVA + textOffset,
            textSize: textSize,
            oslogVA: baseVA + oslogOffset,
            oslogSize: oslogSize
        )
        if duplicateDylib {
            writeDylib(
                into: &data,
                headerOffset: 0x7000,
                installName: installName,
                textVA: baseVA + textOffset,
                textSize: textSize,
                oslogVA: baseVA + oslogOffset,
                oslogSize: oslogSize
            )
        }

        // Write oslog literal.
        let literal = includeFcntlLogString
            ? "%{public}@ Failed to call fcntl on fd for %@: (%s)\0"
            : "%{public}@ Something else\0"
        data.replaceSubrange(Int(oslogOffset)..<(Int(oslogOffset) + literal.utf8.count), with: Data(literal.utf8))

        // Cold logger helper at textOffset + 0x200.
        let coldOffset = textOffset + 0x200
        writeUInt32(&data, at: coldOffset, 0xD503_237F) // pacibsp
        let literalVA = baseVA + oslogOffset
        let xrefPC = baseVA + coldOffset + 4
        let (adrpW, addW) = encodeADRPAdd(rd: 3, fromPC: xrefPC, toVA: literalVA)
        writeUInt32(&data, at: coldOffset + 4, adrpW)
        writeUInt32(&data, at: coldOffset + 8, addW)
        writeUInt32(&data, at: coldOffset + 12, 0xD65F_0FFF) // retab

        // fcntl failure block at textOffset + 0x100.
        let failBlockOffset = textOffset + 0x100
        writeUInt32(&data, at: failBlockOffset, callColdLogger ? encodeBL(from: failBlockOffset, to: coldOffset) : 0xD503_201F)
        writeUInt32(&data, at: failBlockOffset + 4, 0xD65F_0FFF)

        // Primary saveData:forSnapshot: sequence at textOffset.
        writeSequence(
            into: &data,
            at: textOffset,
            failBlockOffset: failBlockOffset,
            w0: word0Override ?? 0x5280_0048,
            w1: word1Override ?? 0x9A88_0508
        )
        if duplicateSequence {
            writeSequence(
                into: &data,
                at: textOffset + 0x80,
                failBlockOffset: failBlockOffset,
                w0: 0x5280_0048,
                w1: 0x9A88_0508
            )
        }

        writeCodeSignature(into: &data, superBlobOffset: codeSignatureOffset, codeLimit: codeSignatureOffset)
        return BinaryImage(data: data)
    }

    private func writeSequence(into data: inout Data, at off: UInt64, failBlockOffset: UInt64, w0: UInt32, w1: UInt32) {
        let openFailOffset = off + 0x50
        let seq: [UInt32] = [
            0x5280_E021,                                        // mov w1, #0x701
            encodeBL(from: off + 0x04, to: off + 0x300),        // bl _open
            0x3100_041F,                                        // cmn w0, #1
            encodeBEq(from: off + 0x0C, to: openFailOffset),    // b.eq openFail
            0xAA00_03F8,                                        // mov x24, x0
            0xAA14_03E0,                                        // mov x0, x20
            encodeBL(from: off + 0x18, to: off + 0x310),        // bl [snapshot contentType]
            encodeBL(from: off + 0x1C, to: off + 0x320),        // bl _XBAppSnapContentTypeMaskForContentType
            0xF27F_041A,                                        // ands x26, x0, #6
            w0,                                                 // mov w8, #2 (or #3)
            w1,                                                 // cinc x8, x8, ne (or nop)
            0xF900_03E8,                                        // str x8, [sp]
            0xAA18_03E0,                                        // mov x0, x24
            0x5280_0801,                                        // mov w1, #0x40
            encodeBL(from: off + 0x38, to: off + 0x330),        // bl _fcntl
            0x3100_041F,                                        // cmn w0, #1
            encodeBEq(from: off + 0x40, to: failBlockOffset),   // b.eq failBlock
        ]
        for (i, w) in seq.enumerated() {
            writeUInt32(&data, at: off + UInt64(i * 4), w)
        }
    }

    private func writeDylib(
        into data: inout Data,
        headerOffset: UInt64,
        installName: String,
        textVA: UInt64,
        textSize: UInt64,
        oslogVA: UInt64,
        oslogSize: UInt64
    ) {
        let nameBytes = Data(installName.utf8) + Data([0])
        let paddedNameLen = (nameBytes.count + 7) & ~7
        let idCmdSize = UInt32(24 + paddedNameLen)
        let segCmdSize = UInt32(72 + 2 * 80)

        writeUInt32(&data, at: headerOffset + 0, 0xFEED_FACF)
        writeUInt32(&data, at: headerOffset + 4, 0x0100_000C)
        writeUInt32(&data, at: headerOffset + 8, 2)
        writeUInt32(&data, at: headerOffset + 12, 6) // MH_DYLIB
        writeUInt32(&data, at: headerOffset + 16, 2) // ncmds
        writeUInt32(&data, at: headerOffset + 20, idCmdSize + segCmdSize)

        let idOff = headerOffset + 32
        writeUInt32(&data, at: idOff, 0x0D) // LC_ID_DYLIB
        writeUInt32(&data, at: idOff + 4, idCmdSize)
        writeUInt32(&data, at: idOff + 8, 24)
        data.replaceSubrange(Int(idOff + 24)..<(Int(idOff + 24) + nameBytes.count), with: nameBytes)

        let segOff = idOff + UInt64(idCmdSize)
        writeUInt32(&data, at: segOff, 0x19) // LC_SEGMENT_64
        writeUInt32(&data, at: segOff + 4, segCmdSize)
        writeFixedString(&data, at: segOff + 8, "__TEXT", length: 16)
        writeUInt64(&data, at: segOff + 24, textVA)
        writeUInt64(&data, at: segOff + 32, (oslogVA + oslogSize) - textVA)
        writeUInt64(&data, at: segOff + 40, textOffset)
        writeUInt64(&data, at: segOff + 48, (oslogVA + oslogSize) - textVA)
        writeUInt32(&data, at: segOff + 56, 5)
        writeUInt32(&data, at: segOff + 60, 5)
        writeUInt32(&data, at: segOff + 64, 2)

        writeSection(&data, at: segOff + 72, sectName: "__text", segName: "__TEXT", addr: textVA, size: textSize)
        writeSection(&data, at: segOff + 72 + 80, sectName: "__oslogstring", segName: "__TEXT", addr: oslogVA, size: oslogSize)
    }

    private func writeSection(_ data: inout Data, at off: UInt64, sectName: String, segName: String, addr: UInt64, size: UInt64) {
        writeFixedString(&data, at: off, sectName, length: 16)
        writeFixedString(&data, at: off + 16, segName, length: 16)
        writeUInt64(&data, at: off + 32, addr)
        writeUInt64(&data, at: off + 40, size)
    }

    private func writeCodeSignature(into data: inout Data, superBlobOffset: UInt64, codeLimit: UInt64) {
        let pageSize: UInt64 = 16384
        let nCodeSlots = UInt32((codeLimit + pageSize - 1) / pageSize)
        let cdOffsetInSB: UInt32 = 20
        let identBytes = Data("com.apple.dyld.cache\0".utf8)
        let identOffset: UInt32 = 44
        let hashOffset: UInt32 = identOffset + UInt32(identBytes.count)
        let cdLength = hashOffset + nCodeSlots * 32
        let sbLength = cdOffsetInSB + cdLength

        writeBE32(&data, at: superBlobOffset + 0, 0xFADE_0CC0)
        writeBE32(&data, at: superBlobOffset + 4, sbLength)
        writeBE32(&data, at: superBlobOffset + 8, 1)
        writeBE32(&data, at: superBlobOffset + 12, 0)
        writeBE32(&data, at: superBlobOffset + 16, cdOffsetInSB)

        let cdOff = superBlobOffset + UInt64(cdOffsetInSB)
        writeBE32(&data, at: cdOff + 0, 0xFADE_0C02)
        writeBE32(&data, at: cdOff + 4, cdLength)
        writeBE32(&data, at: cdOff + 8, 0x0002_0400)
        writeBE32(&data, at: cdOff + 12, 0x2) // CS_ADHOC
        writeBE32(&data, at: cdOff + 16, hashOffset)
        writeBE32(&data, at: cdOff + 20, identOffset)
        writeBE32(&data, at: cdOff + 24, 0) // nSpecialSlots
        writeBE32(&data, at: cdOff + 28, nCodeSlots)
        writeBE32(&data, at: cdOff + 32, UInt32(codeLimit))
        data[Int(cdOff + 36)] = 32 // SHA-256 size
        data[Int(cdOff + 37)] = 2  // SHA-256 type
        data[Int(cdOff + 39)] = 14 // 16 KiB pages
        data.replaceSubrange(Int(cdOff + UInt64(identOffset))..<(Int(cdOff + UInt64(identOffset)) + identBytes.count), with: identBytes)

        for page in 0..<Int(nCodeSlots) {
            let start = UInt64(page) * pageSize
            let end = min(start + pageSize, codeLimit)
            let digest = Data(SHA256.hash(data: data[Int(start)..<Int(end)]))
            let slotOff = cdOff + UInt64(hashOffset) + UInt64(page * 32)
            data.replaceSubrange(Int(slotOff)..<(Int(slotOff) + 32), with: digest)
        }
    }

    private func encodeADRPAdd(rd: UInt32, fromPC pc: UInt64, toVA target: UInt64) -> (UInt32, UInt32) {
        let delta = Int64(bitPattern: (target & ~0xFFF) &- (pc & ~0xFFF)) >> 12
        let immlo = UInt32(delta & 3)
        let immhi = UInt32((delta >> 2) & 0x7FFFF)
        let adrp = 0x9000_0000 | (immlo << 29) | (immhi << 5) | rd
        let add = 0x9100_0000 | (UInt32(target & 0xFFF) << 10) | (rd << 5) | rd
        return (adrp, add)
    }

    private func encodeBL(from src: UInt64, to dst: UInt64) -> UInt32 {
        let delta = (Int64(bitPattern: dst) - Int64(bitPattern: src)) >> 2
        return 0x9400_0000 | UInt32(truncatingIfNeeded: delta & 0x03FF_FFFF)
    }

    private func encodeBEq(from src: UInt64, to dst: UInt64) -> UInt32 {
        let delta = (Int64(bitPattern: dst) - Int64(bitPattern: src)) >> 2
        return 0x5400_0000 | (UInt32(truncatingIfNeeded: delta & 0x7FFFF) << 5)
    }

    private func writeFixedString(_ data: inout Data, at off: UInt64, _ string: String, length: Int) {
        let bytes = Array(string.utf8.prefix(length))
        data.replaceSubrange(Int(off)..<(Int(off) + bytes.count), with: bytes)
    }

    private func writeUInt32(_ data: inout Data, at off: UInt64, _ value: UInt32) {
        var le = value.littleEndian
        withUnsafeBytes(of: &le) { data.replaceSubrange(Int(off)..<(Int(off) + 4), with: $0) }
    }

    private func writeUInt64(_ data: inout Data, at off: UInt64, _ value: UInt64) {
        var le = value.littleEndian
        withUnsafeBytes(of: &le) { data.replaceSubrange(Int(off)..<(Int(off) + 8), with: $0) }
    }

    private func writeBE32(_ data: inout Data, at off: UInt64, _ value: UInt32) {
        var be = value.bigEndian
        withUnsafeBytes(of: &be) { data.replaceSubrange(Int(off)..<(Int(off) + 4), with: $0) }
    }
}
