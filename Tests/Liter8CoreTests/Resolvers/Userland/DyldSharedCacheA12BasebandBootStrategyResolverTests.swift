import CryptoKit
import Foundation
import XCTest
@testable import Liter8Core

final class DyldSharedCacheA12BasebandBootStrategyResolverTests: XCTestCase {
    private static let real24B156Subcache19Path =
        "/Users/tretrauit/Documents/code/firmware-research/work-d331pap-hybrid27/hybrid-bundle/preboot-stage/Cryptexes/OS/System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64e.19"

    func testResolvesAndAppliesIdempotentlyWithCodeSignatureVerification() throws {
        let builder = SyntheticTelephonyDSCBuilder()
        let image = builder.buildImage()
        let resolver = DyldSharedCacheA12BasebandBootStrategyResolver()

        let records = try resolver.resolve(in: image)
        let dataRecords = records.filter { $0.id.hasPrefix("dsc.telephonycapabilities.boot-strategy.") }
        let csRecords = records.filter { $0.id.hasPrefix("dsc.codesignature.page-") }

        XCTAssertEqual(dataRecords.count, 4)
        XCTAssertEqual(csRecords.count, 1)
        XCTAssertEqual(records.count, 5)
        XCTAssertEqual(dataRecords.map(\.id), [
            "dsc.telephonycapabilities.boot-strategy.d321",
            "dsc.telephonycapabilities.boot-strategy.d331",
            "dsc.telephonycapabilities.boot-strategy.d331p",
            "dsc.telephonycapabilities.boot-strategy.n841",
        ])
        XCTAssertEqual(csRecords.map(\.id), ["dsc.codesignature.page-2"])

        for record in dataRecords {
            XCTAssertEqual(record.originalWord, 0)
            XCTAssertEqual(record.replacementWord, 1)
        }

        let applied = try GuardedPatchApplier.apply(records, to: image)
        XCTAssertTrue(applied.dispositions.values.allSatisfy { $0 == .applied })

        let patchedImage = BinaryImage(data: applied.data)
        try assertAllCodeDirectorySlotsMatch(in: patchedImage)

        // Neighboring products (0x55/0x56 = 0, 0x57/0x58 = 2, peers = 1) must stay untouched.
        XCTAssertEqual(try patchedImage.readUInt32(at: builder.tableSlotOffset(product: 0x55)), 0)
        XCTAssertEqual(try patchedImage.readUInt32(at: builder.tableSlotOffset(product: 0x56)), 0)
        XCTAssertEqual(try patchedImage.readUInt32(at: builder.tableSlotOffset(product: 0x57)), 2)
        XCTAssertEqual(try patchedImage.readUInt32(at: builder.tableSlotOffset(product: 0x58)), 2)
        for peer in [0x52, 0x53, 0x59, 0x5A, 0x5B, 0x5C, 0x5D] {
            XCTAssertEqual(try patchedImage.readUInt32(at: builder.tableSlotOffset(product: UInt32(peer))), 1)
        }

        // Re-resolve and re-apply must be idempotent.
        let reresolved = try resolver.resolve(in: patchedImage)
        XCTAssertEqual(reresolved, records)
        let reapplied = try GuardedPatchApplier.apply(reresolved, to: patchedImage)
        XCTAssertEqual(reapplied.data, applied.data)
        XCTAssertTrue(reapplied.dispositions.values.allSatisfy { $0 == .alreadyApplied })
    }

    func testFailsClosedOnMissingOrDuplicateDylibAndMissingEnumProof() throws {
        let resolver = DyldSharedCacheA12BasebandBootStrategyResolver()

        var wrongName = SyntheticTelephonyDSCBuilder()
        wrongName.installName = "/usr/lib/libOther.dylib"
        assertThrows(try resolver.resolve(in: wrongName.buildImage())) { error in
            guard case PatchfinderError.missingAnchor("/usr/lib/libTelephonyCapabilities.dylib") = error else {
                XCTFail("expected missingAnchor, got \(error)")
                return
            }
        }

        var duplicateDylib = SyntheticTelephonyDSCBuilder()
        duplicateDylib.duplicateDylib = true
        assertThrows(try resolver.resolve(in: duplicateDylib.buildImage())) { error in
            guard case PatchfinderError.ambiguousAnchor("/usr/lib/libTelephonyCapabilities.dylib", count: 2) = error else {
                XCTFail("expected ambiguousAnchor, got \(error)")
                return
            }
        }

        var missingEnumString = SyntheticTelephonyDSCBuilder()
        missingEnumString.includeAlwaysOnString = false
        assertThrows(try resolver.resolve(in: missingEnumString.buildImage())) { error in
            guard case PatchfinderError.missingAnchor = error else {
                XCTFail("expected missingAnchor, got \(error)")
                return
            }
        }
    }

    func testFailsClosedOnAmbiguousTableMixedStateCorruptPreimageAndStaleSignature() throws {
        let resolver = DyldSharedCacheA12BasebandBootStrategyResolver()

        var duplicateFn = SyntheticTelephonyDSCBuilder()
        duplicateFn.duplicateTableFunction = true
        assertThrows(try resolver.resolve(in: duplicateFn.buildImage())) { error in
            guard case PatchfinderError.ambiguousCandidate(_, let offsets) = error, offsets.count == 2 else {
                XCTFail("expected ambiguousCandidate(2), got \(error)")
                return
            }
        }

        var badPeer = SyntheticTelephonyDSCBuilder()
        badPeer.peerOverrides[0x52] = 0
        assertThrows(try resolver.resolve(in: badPeer.buildImage())) { error in
            guard case PatchfinderError.preimageMismatch(let id, _, _, _) = error else {
                XCTFail("expected preimageMismatch on peer 0x52, got \(error)")
                return
            }
            XCTAssertEqual(id, "dsc.telephonycapabilities.peer.j317/j318")
        }

        var badTarget = SyntheticTelephonyDSCBuilder()
        badTarget.targetOverrides[0x51] = 2
        assertThrows(try resolver.resolve(in: badTarget.buildImage())) { error in
            guard case PatchfinderError.preimageMismatch(let id, _, _, _) = error else {
                XCTFail("expected preimageMismatch on d331p, got \(error)")
                return
            }
            XCTAssertEqual(id, "dsc.telephonycapabilities.boot-strategy.d331p")
        }

        // Mixed state: only d331p patched to 1 while d321/d331/n841 remain 0.
        var mixed = SyntheticTelephonyDSCBuilder()
        mixed.targetOverrides[0x51] = 1
        assertThrows(try resolver.resolve(in: mixed.buildImage())) { error in
            guard case PatchfinderError.invalidFixture = error else {
                XCTFail("expected invalidFixture on mixed state, got \(error)")
                return
            }
        }

        // Patched table with stale un-updated CS_CodeDirectory hash must fail closed.
        let builder = SyntheticTelephonyDSCBuilder()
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
            XCTAssertEqual(id, "dsc.codesignature.page-2")
        }
    }

    func testReal24B156Subcache19() throws {
        let url = URL(fileURLWithPath: Self.real24B156Subcache19Path)
        guard FileManager.default.fileExists(atPath: url.path) else {
            throw XCTSkip("local 24B156 dyld_shared_cache_arm64e.19 is absent")
        }

        let image = try BinaryImage(contentsOf: url)
        let resolver = DyldSharedCacheA12BasebandBootStrategyResolver()
        let records = try resolver.resolve(in: image)

        let dataRecords = records.filter { $0.id.hasPrefix("dsc.telephonycapabilities.boot-strategy.") }
        let csRecords = records.filter { $0.id.hasPrefix("dsc.codesignature.page-") }
        XCTAssertEqual(dataRecords.count, 4)
        XCTAssertEqual(csRecords.count, 1)
        XCTAssertEqual(records.count, 5)
        XCTAssertEqual(dataRecords.map(\.offset), [
            0x600_7958, // 0x4f d321
            0x600_795C, // 0x50 d331
            0x600_7960, // 0x51 d331p
            0x600_796C, // 0x54 n841
        ])
        XCTAssertEqual(csRecords.map(\.id), ["dsc.codesignature.page-6145"])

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

// MARK: - Synthetic DSC Builder

private struct SyntheticTelephonyDSCBuilder {
    var installName = "/usr/lib/libTelephonyCapabilities.dylib"
    var duplicateDylib = false
    var includeAlwaysOnString = true
    var duplicateTableFunction = false
    var targetOverrides: [UInt32: UInt32] = [:]
    var peerOverrides: [UInt32: UInt32] = [:]

    let baseVA: UInt64 = 0x1C840_0000
    let mappingOffset: UInt64 = 0x238
    let headerOffset: UInt64 = 0x4000       // Page 1
    let textOffset: UInt64 = 0x4800         // Page 1
    let constOffset: UInt64 = 0x8100        // Page 2
    let cstringOffset: UInt64 = 0x9000      // Page 2
    let codeSignatureOffset: UInt64 = 0xC000 // 3 pages (0..2)

    let baseProduct: UInt32 = 0x21
    let maxDelta: UInt32 = 0x40 // covers 0x21..0x61

    func tableSlotOffset(product: UInt32) -> UInt64 {
        constOffset + UInt64(product - baseProduct) * 4
    }

    func buildImage() -> BinaryImage {
        let csAreaSize: UInt64 = 0x1000
        var data = Data(count: Int(codeSignatureOffset + csAreaSize))

        let magicData = Data("dyld_v1  arm64e\0".utf8)
        data.replaceSubrange(0..<16, with: magicData)
        writeUInt32(&data, at: 0x10, UInt32(mappingOffset))
        writeUInt32(&data, at: 0x14, 1)
        writeUInt64(&data, at: 0x28, codeSignatureOffset)
        writeUInt64(&data, at: 0x30, csAreaSize)

        writeUInt64(&data, at: mappingOffset, baseVA)
        writeUInt64(&data, at: mappingOffset + 8, codeSignatureOffset)
        writeUInt64(&data, at: mappingOffset + 16, 0)
        writeUInt32(&data, at: mappingOffset + 24, 5)
        writeUInt32(&data, at: mappingOffset + 28, 5)

        writeMachODylib(
            into: &data,
            headerOffset: headerOffset,
            installName: installName,
            sections: [
                ("__TEXT", "__text", baseVA + textOffset, 0x200),
                ("__TEXT", "__const", baseVA + constOffset, 0x200),
                ("__TEXT", "__cstring", baseVA + cstringOffset, 0x100),
            ]
        )

        // __cstring literals
        let alwaysStr = includeAlwaysOnString ? "kAlwaysOn\0" : "kOtherOnX\0"
        let flexStr = "kFlexible\0"
        let alwaysOff = cstringOffset + 0x10
        let flexOff = cstringOffset + 0x30
        data.replaceSubrange(Int(alwaysOff)..<Int(alwaysOff + UInt64(alwaysStr.utf8.count)), with: alwaysStr.utf8)
        data.replaceSubrange(Int(flexOff)..<Int(flexOff + UInt64(flexStr.utf8.count)), with: flexStr.utf8)

        // asString(BasebandBootStrategy) at textOffset + 0x00
        let asStringBase = textOffset
        let alwaysLanding = asStringBase + 0x20
        let flexLanding = asStringBase + 0x30
        writeUInt32(&data, at: asStringBase + 0x00, 0x7100_081F) // cmp w0, #2
        writeUInt32(&data, at: asStringBase + 0x04, encodeBEq(from: asStringBase + 0x04, to: flexLanding))
        writeUInt32(&data, at: asStringBase + 0x08, 0x7100_041F) // cmp w0, #1
        writeUInt32(&data, at: asStringBase + 0x0C, encodeBEq(from: asStringBase + 0x0C, to: alwaysLanding))
        writeUInt32(&data, at: asStringBase + 0x10, 0x3500_0180) // cbnz w0, +0x30
        // alwaysLanding: ADRP+ADD x10 -> kAlwaysOn
        writeUInt32(&data, at: alwaysLanding, encodeADRP(rd: 10, pc: baseVA + alwaysLanding, target: baseVA + alwaysOff))
        writeUInt32(&data, at: alwaysLanding + 4, encodeAddImm(rd: 10, rn: 10, imm12: UInt32((baseVA + alwaysOff) & 0xFFF)))
        writeUInt32(&data, at: alwaysLanding + 8, ARM64.ret)
        // flexLanding: ADRP+ADD x10 -> kFlexible
        writeUInt32(&data, at: flexLanding, encodeADRP(rd: 10, pc: baseVA + flexLanding, target: baseVA + flexOff))
        writeUInt32(&data, at: flexLanding + 4, encodeAddImm(rd: 10, rn: 10, imm12: UInt32((baseVA + flexOff) & 0xFFF)))
        writeUInt32(&data, at: flexLanding + 8, ARM64.ret)

        // getBasebandBootStrategyForProduct at textOffset + 0x60
        writeTableGetter(into: &data, at: textOffset + 0x60)
        if duplicateTableFunction {
            writeTableGetter(into: &data, at: textOffset + 0xA0)
        }

        // Lookup table at constOffset
        for idx in 0...maxDelta {
            let product = baseProduct + idx
            var val: UInt32 = 0
            if [0x52, 0x53, 0x59, 0x5A, 0x5B, 0x5C, 0x5D].contains(product) {
                val = 1
            } else if [0x57, 0x58].contains(product) {
                val = 2
            }
            if let override = targetOverrides[product] {
                val = override
            }
            if let override = peerOverrides[product] {
                val = override
            }
            writeUInt32(&data, at: constOffset + UInt64(idx) * 4, val)
        }

        if duplicateDylib {
            writeMachODylib(
                into: &data,
                headerOffset: 0xA000,
                installName: installName,
                sections: [("__TEXT", "__text", baseVA + 0xA800, 0x40)]
            )
        }

        writeCodeSignature(into: &data)
        return BinaryImage(data: data)
    }

    private func writeTableGetter(into data: inout Data, at fnOff: UInt64) {
        let tableVA = baseVA + constOffset
        writeUInt32(&data, at: fnOff + 0x00, 0x5100_0008 | (baseProduct << 10))
        writeUInt32(&data, at: fnOff + 0x04, 0x7100_011F | (maxDelta << 10))
        writeUInt32(&data, at: fnOff + 0x08, 0x5400_00A8)
        writeUInt32(&data, at: fnOff + 0x0C, encodeADRP(rd: 9, pc: baseVA + fnOff + 0x0C, target: tableVA))
        writeUInt32(&data, at: fnOff + 0x10, encodeAddImm(rd: 9, rn: 9, imm12: UInt32(tableVA & 0xFFF)))
        writeUInt32(&data, at: fnOff + 0x14, 0xB868_5920)
        writeUInt32(&data, at: fnOff + 0x18, ARM64.ret)
        writeUInt32(&data, at: fnOff + 0x1C, 0x5280_0000)
        writeUInt32(&data, at: fnOff + 0x20, ARM64.ret)
    }

    private func encodeADRP(rd: UInt32, pc: UInt64, target: UInt64) -> UInt32 {
        let deltaPages = (Int64(bitPattern: target & ~0xFFF) - Int64(bitPattern: pc & ~0xFFF)) >> 12
        let imm21 = UInt32(bitPattern: Int32(deltaPages)) & 0x1F_FFFF
        let immlo = imm21 & 0x3
        let immhi = (imm21 >> 2) & 0x7FFFF
        return 0x9000_0000 | (immlo << 29) | (immhi << 5) | (rd & 0x1F)
    }

    private func encodeAddImm(rd: UInt32, rn: UInt32, imm12: UInt32) -> UInt32 {
        0x9100_0000 | ((imm12 & 0xFFF) << 10) | ((rn & 0x1F) << 5) | (rd & 0x1F)
    }

    private func encodeBEq(from: UInt64, to: UInt64) -> UInt32 {
        let deltaWords = (Int64(to) - Int64(from)) >> 2
        let imm19 = UInt32(bitPattern: Int32(deltaWords)) & 0x7FFFF
        return 0x5400_0000 | (imm19 << 5)
    }

    private func writeMachODylib(
        into data: inout Data,
        headerOffset: UInt64,
        installName: String,
        sections: [(segment: String, section: String, va: UInt64, size: UInt64)]
    ) {
        var nameBytes = Data(installName.utf8)
        nameBytes.append(0)
        while nameBytes.count % 8 != 0 { nameBytes.append(0) }
        let idCmdSize = UInt32(24 + nameBytes.count)
        let segCmdSize = UInt32(72 + sections.count * 80)

        writeUInt32(&data, at: headerOffset + 0, 0xFEED_FACF)
        writeUInt32(&data, at: headerOffset + 4, 0x0100_000C)
        writeUInt32(&data, at: headerOffset + 8, 0x8000_0002)
        writeUInt32(&data, at: headerOffset + 12, 6)
        writeUInt32(&data, at: headerOffset + 16, 2)
        writeUInt32(&data, at: headerOffset + 20, idCmdSize + segCmdSize)

        let idOff = headerOffset + 32
        writeUInt32(&data, at: idOff + 0, 0x0D)
        writeUInt32(&data, at: idOff + 4, idCmdSize)
        writeUInt32(&data, at: idOff + 8, 24)
        data.replaceSubrange(Int(idOff + 24)..<Int(idOff + 24 + UInt64(nameBytes.count)), with: nameBytes)

        let segOff = idOff + UInt64(idCmdSize)
        writeUInt32(&data, at: segOff + 0, 0x19)
        writeUInt32(&data, at: segOff + 4, segCmdSize)
        writePaddedASCII(&data, at: segOff + 8, "__TEXT", count: 16)
        writeUInt64(&data, at: segOff + 24, baseVA + headerOffset)
        writeUInt64(&data, at: segOff + 32, 0x8000)
        writeUInt64(&data, at: segOff + 40, headerOffset)
        writeUInt64(&data, at: segOff + 48, 0x8000)
        writeUInt32(&data, at: segOff + 56, 5)
        writeUInt32(&data, at: segOff + 60, 5)
        writeUInt32(&data, at: segOff + 64, UInt32(sections.count))

        for (index, sec) in sections.enumerated() {
            let sOff = segOff + 72 + UInt64(index * 80)
            writePaddedASCII(&data, at: sOff + 0, sec.section, count: 16)
            writePaddedASCII(&data, at: sOff + 16, sec.segment, count: 16)
            writeUInt64(&data, at: sOff + 32, sec.va)
            writeUInt64(&data, at: sOff + 40, sec.size)
        }
    }

    private func writeCodeSignature(into data: inout Data) {
        let pageSize: UInt64 = 16384
        let nCodeSlots = UInt32((codeSignatureOffset + pageSize - 1) / pageSize)
        let cdOffset: UInt64 = 20
        let ident = Data("com.apple.dyld.subcache\0".utf8)
        let identOffset: UInt32 = 44
        let hashOffset: UInt32 = identOffset + UInt32(ident.count)
        let cdLength = hashOffset + nCodeSlots * 32
        let sbLength = UInt32(cdOffset) + cdLength

        let sb = codeSignatureOffset
        writeBEUInt32(&data, at: sb + 0, 0xFADE_0CC0)
        writeBEUInt32(&data, at: sb + 4, sbLength)
        writeBEUInt32(&data, at: sb + 8, 1)
        writeBEUInt32(&data, at: sb + 12, 0)
        writeBEUInt32(&data, at: sb + 16, UInt32(cdOffset))

        let cd = sb + cdOffset
        writeBEUInt32(&data, at: cd + 0, 0xFADE_0C02)
        writeBEUInt32(&data, at: cd + 4, cdLength)
        writeBEUInt32(&data, at: cd + 8, 0x20400)
        writeBEUInt32(&data, at: cd + 12, 0x2)
        writeBEUInt32(&data, at: cd + 16, hashOffset)
        writeBEUInt32(&data, at: cd + 20, identOffset)
        writeBEUInt32(&data, at: cd + 24, 0)
        writeBEUInt32(&data, at: cd + 28, nCodeSlots)
        writeBEUInt32(&data, at: cd + 32, UInt32(codeSignatureOffset))
        data[Int(cd + 36)] = 32
        data[Int(cd + 37)] = 2
        data[Int(cd + 38)] = 0
        data[Int(cd + 39)] = 14
        writeBEUInt32(&data, at: cd + 40, 0)
        data.replaceSubrange(Int(cd + UInt64(identOffset))..<Int(cd + UInt64(hashOffset)), with: ident)

        let hashTable = cd + UInt64(hashOffset)
        for pageIndex in 0..<Int(nCodeSlots) {
            let start = UInt64(pageIndex) * pageSize
            let end = min(start + pageSize, codeSignatureOffset)
            let digest = Data(SHA256.hash(data: data[Int(start)..<Int(end)]))
            let slotStart = Int(hashTable + UInt64(pageIndex * 32))
            data.replaceSubrange(slotStart..<(slotStart + 32), with: digest)
        }
    }

    private func writePaddedASCII(_ data: inout Data, at offset: UInt64, _ text: String, count: Int) {
        let bytes = Array(text.utf8.prefix(count))
        for i in 0..<count {
            data[Int(offset) + i] = i < bytes.count ? bytes[i] : 0
        }
    }

    private func writeUInt32(_ data: inout Data, at offset: UInt64, _ value: UInt32) {
        var little = value.littleEndian
        withUnsafeBytes(of: &little) { data.replaceSubrange(Int(offset)..<(Int(offset) + 4), with: $0) }
    }

    private func writeUInt64(_ data: inout Data, at offset: UInt64, _ value: UInt64) {
        var little = value.littleEndian
        withUnsafeBytes(of: &little) { data.replaceSubrange(Int(offset)..<(Int(offset) + 8), with: $0) }
    }

    private func writeBEUInt32(_ data: inout Data, at offset: UInt64, _ value: UInt32) {
        var big = value.bigEndian
        withUnsafeBytes(of: &big) { data.replaceSubrange(Int(offset)..<(Int(offset) + 4), with: $0) }
    }
}
