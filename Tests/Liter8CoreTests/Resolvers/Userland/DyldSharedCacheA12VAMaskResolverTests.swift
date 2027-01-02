import CryptoKit
import Foundation
import XCTest
@testable import Liter8Core

final class DyldSharedCacheA12VAMaskResolverTests: XCTestCase {
    private static let real24B156SubcachePath =
        "/Users/tretrauit/Documents/code/firmware-research/work-d331pap-hybrid27/hybrid-bundle/preboot-stage/Cryptexes/OS/System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64e.01"

    func testResolvesAndAppliesIdempotentlyWithCodeSignatureVerification() throws {
        let builder = SyntheticDSCBuilder()
        let image = builder.buildImage()
        let resolver = DyldSharedCacheA12VAMaskResolver()

        let records = try resolver.resolve(in: image)

        let movRecords = records.filter { $0.id.hasPrefix("dsc.libobjc.text.mov.") }
        let andRecords = records.filter { $0.id.hasPrefix("dsc.libobjc.text.and.") }
        let andsRecords = records.filter { $0.id.hasPrefix("dsc.libobjc.text.ands.") }
        let constRecords = records.filter { $0.id.hasPrefix("dsc.libobjc.const.") }
        let swiftRecords = records.filter { $0.id.hasPrefix("dsc.libswiftCore.text.and.") }
        let csRecords = records.filter { $0.id.hasPrefix("dsc.codesignature.page-") }

        XCTAssertEqual(movRecords.count, 1)
        XCTAssertEqual(andRecords.count, 1)
        XCTAssertEqual(andsRecords.count, 1)
        XCTAssertEqual(constRecords.count, 2)
        XCTAssertEqual(swiftRecords.count, 3)
        XCTAssertEqual(csRecords.count, 3)
        XCTAssertEqual(records.count, 11)
        XCTAssertEqual(Set(records.map(\.id)).count, records.count)

        XCTAssertEqual(movRecords.first?.offset, builder.objcMovWithMovkOffset)
        XCTAssertEqual(movRecords.first?.originalWord, 0xB27D_9FE8)
        XCTAssertEqual(movRecords.first?.replacementWord, 0xB27D_8FE8)

        XCTAssertEqual(andRecords.first?.offset, builder.objcAndOffset)
        XCTAssertEqual(andRecords.first?.originalWord, 0x927D_9D08)
        XCTAssertEqual(andRecords.first?.replacementWord, 0x927D_8108)

        XCTAssertEqual(andsRecords.first?.offset, builder.objcAndsOffset)
        XCTAssertEqual(andsRecords.first?.originalWord, 0xF27D_9D00)
        XCTAssertEqual(andsRecords.first?.replacementWord, 0xF27D_8100)

        XCTAssertEqual(
            constRecords.map(\.offset),
            [builder.objcConstRWDataMaskOffset, builder.objcConstISAClassMaskOffset]
        )
        XCTAssertEqual(
            swiftRecords.map(\.offset),
            [
                builder.swiftDirectOffset,
                builder.swiftPreIndexedOffset,
                builder.swiftBranchTargetOffset,
            ]
        )
        XCTAssertEqual(csRecords.map(\.id), [
            "dsc.codesignature.page-1",
            "dsc.codesignature.page-2",
            "dsc.codesignature.page-3",
        ])

        let applied = try GuardedPatchApplier.apply(records, to: image)
        XCTAssertTrue(applied.dispositions.values.allSatisfy { $0 == .applied })

        let patchedImage = BinaryImage(data: applied.data)

        // Ignored instructions and decoy constants must remain untouched.
        XCTAssertEqual(try patchedImage.readUInt32(at: builder.objcBareMovOffset), 0xB27D_9FE9)
        XCTAssertEqual(try patchedImage.readUInt32(at: builder.objcMismatchedMovkOffset), 0xB27D_9FEA)
        XCTAssertEqual(try patchedImage.readUInt64(at: builder.objcDecoyConstOffset), 0x0000_07FF_FFFF_FFF8)
        XCTAssertEqual(try patchedImage.readUInt32(at: builder.swiftUnrelatedAndOffset), 0x927D_9D08)
        XCTAssertEqual(try patchedImage.readUInt32(at: builder.swiftStackSpillAndOffset), 0x927D_9D08)
        XCTAssertEqual(try patchedImage.readUInt32(at: builder.swiftPreexistingMask36Offset), 0x927D_8108)

        try assertAllCodeDirectorySlotsMatch(in: patchedImage)

        // Re-resolving and re-applying on the patched buffer must be idempotent.
        let reresolved = try resolver.resolve(in: patchedImage)
        XCTAssertEqual(reresolved, records)

        let reapplied = try GuardedPatchApplier.apply(reresolved, to: patchedImage)
        XCTAssertEqual(reapplied.data, applied.data)
        XCTAssertTrue(reapplied.dispositions.values.allSatisfy { $0 == .alreadyApplied })
    }

    func testFailsClosedOnMissingAndDuplicateDylibs() throws {
        let resolver = DyldSharedCacheA12VAMaskResolver()

        var missingObjc = SyntheticDSCBuilder()
        missingObjc.objcInstallName = "/usr/lib/libother.A.dylib"
        assertThrows(try resolver.resolve(in: missingObjc.buildImage())) { error in
            guard case PatchfinderError.missingAnchor("/usr/lib/libobjc.A.dylib") = error else {
                XCTFail("expected missingAnchor for libobjc, got \(error)")
                return
            }
        }

        var missingSwift = SyntheticDSCBuilder()
        missingSwift.swiftInstallName = "/usr/lib/swift/libswiftOther.dylib"
        assertThrows(try resolver.resolve(in: missingSwift.buildImage())) { error in
            guard case PatchfinderError.missingAnchor("/usr/lib/swift/libswiftCore.dylib") = error else {
                XCTFail("expected missingAnchor for libswiftCore, got \(error)")
                return
            }
        }

        var duplicateObjc = SyntheticDSCBuilder()
        duplicateObjc.extraDylibInstallName = "/usr/lib/libobjc.A.dylib"
        assertThrows(try resolver.resolve(in: duplicateObjc.buildImage())) { error in
            guard case PatchfinderError.ambiguousAnchor("/usr/lib/libobjc.A.dylib", count: 2) = error else {
                XCTFail("expected ambiguousAnchor for libobjc, got \(error)")
                return
            }
        }

        var duplicateSwift = SyntheticDSCBuilder()
        duplicateSwift.extraDylibInstallName = "/usr/lib/swift/libswiftCore.dylib"
        assertThrows(try resolver.resolve(in: duplicateSwift.buildImage())) { error in
            guard case PatchfinderError.ambiguousAnchor("/usr/lib/swift/libswiftCore.dylib", count: 2) = error else {
                XCTFail("expected ambiguousAnchor for libswiftCore, got \(error)")
                return
            }
        }
    }

    func testFailsClosedOnInvalidHeaderAndCodeSignature() throws {
        let resolver = DyldSharedCacheA12VAMaskResolver()

        var badMagic = SyntheticDSCBuilder()
        badMagic.magic = "dyld_v1  arm64\0\0"
        assertThrows(try resolver.resolve(in: badMagic.buildImage())) { error in
            guard case PatchfinderError.invalidFixture = error else {
                XCTFail("expected invalidFixture, got \(error)")
                return
            }
        }

        var notAdhoc = SyntheticDSCBuilder()
        notAdhoc.csFlags = 0
        assertThrows(try resolver.resolve(in: notAdhoc.buildImage())) { error in
            guard case PatchfinderError.invalidFixture = error else {
                XCTFail("expected invalidFixture, got \(error)")
                return
            }
        }

        var wrongHashType = SyntheticDSCBuilder()
        wrongHashType.hashType = 1
        assertThrows(try resolver.resolve(in: wrongHashType.buildImage())) { error in
            guard case PatchfinderError.invalidFixture = error else {
                XCTFail("expected invalidFixture, got \(error)")
                return
            }
        }

        var wrongPageSize = SyntheticDSCBuilder()
        wrongPageSize.pageSizeLog2 = 12
        assertThrows(try resolver.resolve(in: wrongPageSize.buildImage())) { error in
            guard case PatchfinderError.invalidFixture = error else {
                XCTFail("expected invalidFixture, got \(error)")
                return
            }
        }

        var wrongCodeLimit = SyntheticDSCBuilder()
        wrongCodeLimit.codeLimitOverride = 0x8000
        assertThrows(try resolver.resolve(in: wrongCodeLimit.buildImage())) { error in
            guard case PatchfinderError.invalidFixture = error else {
                XCTFail("expected invalidFixture, got \(error)")
                return
            }
        }

        let corruptHash = SyntheticDSCBuilder()
        var corruptData = corruptHash.buildImage().data
        let layout = try DyldSharedCacheLayout(image: BinaryImage(data: corruptData))
        let slot1 = Int(try layout.codeDirectory.codeSlotOffset(forPage: 1))
        corruptData[slot1] ^= 0xFF
        assertThrows(try resolver.resolve(in: BinaryImage(data: corruptData))) { error in
            guard case PatchfinderError.preimageMismatch(let id, _, _, _) = error else {
                XCTFail("expected preimageMismatch, got \(error)")
                return
            }
            XCTAssertEqual(id, "dsc.codesignature.page-1")
        }
    }

    func testFailsClosedOnMixedOrCorruptedStateAndMissingCluster() throws {
        let resolver = DyldSharedCacheA12VAMaskResolver()
        let builder = SyntheticDSCBuilder()
        let cleanImage = builder.buildImage()
        let cleanRecords = try resolver.resolve(in: cleanImage)
        let patchedData = try GuardedPatchApplier.apply(cleanRecords, to: cleanImage).data

        // 1. Mixed state within libobjc __TEXT,__text.
        var mixedTextData = cleanImage.data
        replaceUInt32(in: &mixedTextData, at: Int(builder.objcAndOffset), with: 0x927D_8108)
        assertThrows(try resolver.resolve(in: BinaryImage(data: mixedTextData))) { error in
            guard case PatchfinderError.invalidFixture = error else {
                XCTFail("expected invalidFixture on mixed libobjc __text, got \(error)")
                return
            }
        }

        // 2. Cross-component mixed state: libobjc patched, libswiftCore still clean.
        var crossMixed = patchedData
        replaceUInt32(in: &crossMixed, at: Int(builder.swiftDirectOffset), with: 0x927D_9D14)
        assertThrows(try resolver.resolve(in: BinaryImage(data: crossMixed))) { error in
            guard case PatchfinderError.invalidFixture = error else {
                XCTFail("expected invalidFixture on cross-dylib mixed state, got \(error)")
                return
            }
        }

        // 3. Patched code with stale un-updated CS_CodeDirectory hash must fail closed.
        var staleCSData = patchedData
        let cleanSlot1 = cleanRecords.first { $0.id == "dsc.codesignature.page-1" }!
        staleCSData.replaceSubrange(
            Int(cleanSlot1.offset)..<(Int(cleanSlot1.offset) + 32),
            with: cleanSlot1.originalBytes
        )
        assertThrows(try resolver.resolve(in: BinaryImage(data: staleCSData))) { error in
            guard case PatchfinderError.preimageMismatch(let id, _, _, _) = error else {
                XCTFail("expected preimageMismatch on stale CS slot, got \(error)")
                return
            }
            XCTAssertEqual(id, "dsc.codesignature.page-1")
        }

        // 4. Unexpected value in objc_debug_* const slot.
        var badConstData = cleanImage.data
        replaceUInt64(in: &badConstData, at: Int(builder.objcConstISAClassMaskOffset), with: 0xDEAD_BEEF)
        assertThrows(try resolver.resolve(in: BinaryImage(data: badConstData))) { error in
            guard case PatchfinderError.preimageMismatch(let id, _, _, _) = error else {
                XCTFail("expected preimageMismatch on const mask, got \(error)")
                return
            }
            XCTAssertEqual(id, "dsc.libobjc.const.objc_debug_isa_class_mask")
        }

        // 5. Missing and duplicate objc_debug_* cluster.
        var missingCluster = SyntheticDSCBuilder()
        missingCluster.includeConstCluster = false
        assertThrows(try resolver.resolve(in: missingCluster.buildImage())) { error in
            guard case PatchfinderError.missingAnchor = error else {
                XCTFail("expected missingAnchor, got \(error)")
                return
            }
        }

        var duplicateCluster = SyntheticDSCBuilder()
        duplicateCluster.duplicateConstCluster = true
        assertThrows(try resolver.resolve(in: duplicateCluster.buildImage())) { error in
            guard case PatchfinderError.ambiguousAnchor(_, count: 2) = error else {
                XCTFail("expected ambiguousAnchor, got \(error)")
                return
            }
        }

        // 6. GuardedPatchApplier rejects corrupted preimage.
        var corruptedTarget = cleanImage.data
        corruptedTarget[Int(builder.swiftDirectOffset)] ^= 0x01
        assertThrows(try GuardedPatchApplier.apply(cleanRecords, to: BinaryImage(data: corruptedTarget))) { error in
            guard case PatchfinderError.preimageMismatch(let id, _, _, _) = error else {
                XCTFail("expected preimageMismatch, got \(error)")
                return
            }
            XCTAssertEqual(id, "dsc.libswiftCore.text.and.\(builder.swiftDirectOffset.hex)")
        }
    }

    func testReal24B156Subcache01() throws {
        let url = URL(fileURLWithPath: Self.real24B156SubcachePath)
        guard FileManager.default.fileExists(atPath: url.path) else {
            throw XCTSkip("local 24B156 dyld_shared_cache_arm64e.01 is absent")
        }

        let image: BinaryImage
        do {
            image = try BinaryImage(contentsOf: url)
        } catch {
            throw XCTSkip("local 24B156 dyld_shared_cache_arm64e.01 could not be opened: \(error)")
        }

        let resolver = DyldSharedCacheA12VAMaskResolver()
        let records = try resolver.resolve(in: image)

        let movCount = records.filter { $0.id.hasPrefix("dsc.libobjc.text.mov.") }.count
        let andCount = records.filter { $0.id.hasPrefix("dsc.libobjc.text.and.") }.count
        let andsCount = records.filter { $0.id.hasPrefix("dsc.libobjc.text.ands.") }.count
        let constCount = records.filter { $0.id.hasPrefix("dsc.libobjc.const.") }.count
        let swiftCount = records.filter { $0.id.hasPrefix("dsc.libswiftCore.text.and.") }.count
        let csCount = records.filter { $0.id.hasPrefix("dsc.codesignature.page-") }.count

        XCTAssertEqual(movCount, 68)
        XCTAssertEqual(andCount, 230)
        XCTAssertEqual(andsCount, 4)
        XCTAssertEqual(movCount + andCount + andsCount, 302)
        XCTAssertEqual(constCount, 2)
        XCTAssertEqual(swiftCount, 9)
        XCTAssertEqual(csCount, 22)
        XCTAssertEqual(records.count, 335)

        let applied = try GuardedPatchApplier.apply(records, to: image)
        XCTAssertEqual(applied.dispositions.count, 335)
        let allApplied = applied.dispositions.values.allSatisfy { $0 == .applied }
        let allAlreadyApplied = applied.dispositions.values.allSatisfy { $0 == .alreadyApplied }
        XCTAssertTrue(allApplied || allAlreadyApplied, "expected uniformly .applied or .alreadyApplied dispositions")

        let patchedImage = BinaryImage(data: applied.data)
        try assertAllCodeDirectorySlotsMatch(in: patchedImage)

        let reresolved = try resolver.resolve(in: patchedImage)
        XCTAssertEqual(reresolved, records)

        let reapplied = try GuardedPatchApplier.apply(reresolved, to: patchedImage)
        XCTAssertEqual(reapplied.data, applied.data)
        XCTAssertEqual(reapplied.dispositions.count, 335)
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
            let actualDigest = Data(SHA256.hash(data: pageBytes))
            let slotOffset = try cd.codeSlotOffset(forPage: pageIndex)
            let expectedDigest = try image.bytes(at: slotOffset, count: Int(cd.hashSize))
            if actualDigest != expectedDigest {
                XCTFail(
                    "CS_CodeDirectory SHA-256 mismatch at page \(pageIndex) (slot \(slotOffset.hex))"
                )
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

    private func replaceUInt32(in data: inout Data, at offset: Int, with value: UInt32) {
        var little = value.littleEndian
        withUnsafeBytes(of: &little) {
            data.replaceSubrange(offset..<(offset + 4), with: $0)
        }
    }

    private func replaceUInt64(in data: inout Data, at offset: Int, with value: UInt64) {
        var little = value.littleEndian
        withUnsafeBytes(of: &little) {
            data.replaceSubrange(offset..<(offset + 8), with: $0)
        }
    }
}

// MARK: - Synthetic DSC Builder

private struct SyntheticDSCBuilder {
    var magic = "dyld_v1  arm64e\0"
    var objcInstallName = "/usr/lib/libobjc.A.dylib"
    var swiftInstallName = "/usr/lib/swift/libswiftCore.dylib"
    var extraDylibInstallName: String?
    var csFlags: UInt32 = 0x2
    var hashType: UInt8 = 2
    var pageSizeLog2: UInt8 = 14
    var codeLimitOverride: UInt32?
    var includeConstCluster = true
    var duplicateConstCluster = false

    let baseVA: UInt64 = 0x18040_0000
    let mappingOffset: UInt64 = 0x238
    let objcHeaderOffset: UInt64 = 0x4000       // Page 1
    let objcTextOffset: UInt64 = 0x4800         // Page 1
    let objcConstOffset: UInt64 = 0x8100        // Page 2
    let swiftHeaderOffset: UInt64 = 0xC000      // Page 3
    let swiftTextOffset: UInt64 = 0xC800        // Page 3
    let codeSignatureOffset: UInt64 = 0x10000   // 4 pages (0..3)

    // Exact recorded locations within the synthetic image for assertions.
    var objcMovWithMovkOffset: UInt64 { objcTextOffset + 0x00 }
    var objcBareMovOffset: UInt64 { objcTextOffset + 0x08 }
    var objcMismatchedMovkOffset: UInt64 { objcTextOffset + 0x10 }
    var objcAndOffset: UInt64 { objcTextOffset + 0x18 }
    var objcAndsOffset: UInt64 { objcTextOffset + 0x1C }

    var objcDecoyConstOffset: UInt64 { objcConstOffset + 0x00 }
    var objcConstRWDataMaskOffset: UInt64 { objcConstOffset + 0x20 }
    var objcConstISAClassMaskOffset: UInt64 { objcConstOffset + 0x48 }

    var swiftDirectOffset: UInt64 { swiftTextOffset + 0x04 }
    var swiftPreIndexedOffset: UInt64 { swiftTextOffset + 0x10 }
    var swiftBranchTargetOffset: UInt64 { swiftTextOffset + 0x24 }
    var swiftUnrelatedAndOffset: UInt64 { swiftTextOffset + 0x2C }
    var swiftStackSpillAndOffset: UInt64 { swiftTextOffset + 0x34 }
    var swiftPreexistingMask36Offset: UInt64 { swiftTextOffset + 0x3C }

    func buildImage() -> BinaryImage {
        let csAreaSize: UInt64 = 0x1000
        var data = Data(count: Int(codeSignatureOffset + csAreaSize))

        // 1. DSC header
        let magicData = Data(magic.utf8)
        data.replaceSubrange(0..<min(16, magicData.count), with: magicData.prefix(16))
        writeUInt32(&data, at: 0x10, UInt32(mappingOffset))
        writeUInt32(&data, at: 0x14, 1)
        writeUInt64(&data, at: 0x28, codeSignatureOffset)
        writeUInt64(&data, at: 0x30, csAreaSize)

        // Single RX mapping covering 0..<codeSignatureOffset
        writeUInt64(&data, at: mappingOffset, baseVA)
        writeUInt64(&data, at: mappingOffset + 8, codeSignatureOffset)
        writeUInt64(&data, at: mappingOffset + 16, 0)
        writeUInt32(&data, at: mappingOffset + 24, 5)
        writeUInt32(&data, at: mappingOffset + 28, 5)

        // 2. Embedded libobjc.A.dylib
        let objcTextSize: UInt64 = 0x100
        let objcConstSize: UInt64 = 0x200
        writeMachODylib(
            into: &data,
            headerOffset: objcHeaderOffset,
            installName: objcInstallName,
            sections: [
                ("__TEXT", "__text", baseVA + objcTextOffset, objcTextSize),
                ("__TEXT", "__const", baseVA + objcConstOffset, objcConstSize),
                // Sibling subcache section (unbacked in this subcache, must be tolerated)
                ("__DATA", "__data", 0x20000_0000, 0x100),
            ]
        )

        // libobjc __TEXT,__text instructions
        writeUInt32(&data, at: objcTextOffset + 0x00, 0xB27D_9FE8) // mov x8, #0x7ffffffff8
        writeUInt32(&data, at: objcTextOffset + 0x04, 0xF2E1_E008) // movk x8, #0xf00, lsl #48
        writeUInt32(&data, at: objcTextOffset + 0x08, 0xB27D_9FE9) // mov x9, #0x7ffffffff8 (no movk)
        writeUInt32(&data, at: objcTextOffset + 0x0C, ARM64.nop)
        writeUInt32(&data, at: objcTextOffset + 0x10, 0xB27D_9FEA) // mov x10, #0x7ffffffff8
        writeUInt32(&data, at: objcTextOffset + 0x14, 0xF2E1_E00B) // movk x11 (Rd mismatch)
        writeUInt32(&data, at: objcTextOffset + 0x18, 0x927D_9D08) // and x8, x8, #0x7ffffffff8
        writeUInt32(&data, at: objcTextOffset + 0x1C, 0xF27D_9D00) // ands x0, x8, #0x7ffffffff8

        // libobjc __TEXT,__const cluster
        writeUInt64(&data, at: objcDecoyConstOffset, 0x0000_07FF_FFFF_FFF8) // Decoy outside cluster
        if includeConstCluster {
            writeConstCluster(into: &data, rwDataMaskOffset: objcConstRWDataMaskOffset)
        }
        if duplicateConstCluster {
            writeConstCluster(into: &data, rwDataMaskOffset: objcConstOffset + 0xA0)
        }

        // 3. Embedded libswiftCore.dylib
        let swiftTextSize: UInt64 = 0x100
        writeMachODylib(
            into: &data,
            headerOffset: swiftHeaderOffset,
            installName: swiftInstallName,
            sections: [
                ("__TEXT", "__text", baseVA + swiftTextOffset, swiftTextSize),
            ]
        )

        // Pattern A: ldr x8, [x26, #0x20]; and x20, x8, #0x7ffffffff8
        writeUInt32(&data, at: swiftTextOffset + 0x00, 0xF940_1348)
        writeUInt32(&data, at: swiftTextOffset + 0x04, 0x927D_9D14)
        // Pattern B: ldr x16, [x26, #8]!; ldr x8, [x26, #0x18]; and x25, x8, #0x7ffffffff8
        writeUInt32(&data, at: swiftTextOffset + 0x08, 0xF840_8F50)
        writeUInt32(&data, at: swiftTextOffset + 0x0C, 0xF940_0F48)
        writeUInt32(&data, at: swiftTextOffset + 0x10, 0x927D_9D19)
        // Pattern C: ldr x8, [x26, #0x20]; sub x9, x29, #0xf0; cbnz x28, +8; ret; and x20, x8, #0x7ffffffff8
        writeUInt32(&data, at: swiftTextOffset + 0x14, 0xF940_1348)
        writeUInt32(&data, at: swiftTextOffset + 0x18, 0xD103_C3A9)
        writeUInt32(&data, at: swiftTextOffset + 0x1C, 0xB500_005C) // cbnz x28, +8 (0x24)
        writeUInt32(&data, at: swiftTextOffset + 0x20, ARM64.ret)
        writeUInt32(&data, at: swiftTextOffset + 0x24, 0x927D_9D14)
        // Unrelated AND (add x8, x8, #7) -> must be ignored
        writeUInt32(&data, at: swiftTextOffset + 0x28, 0x9100_1D08)
        writeUInt32(&data, at: swiftTextOffset + 0x2C, 0x927D_9D08)
        // Stack spill AND (ldr x8, [sp, #0x20]) -> must be ignored
        writeUInt32(&data, at: swiftTextOffset + 0x30, 0xF940_13E8)
        writeUInt32(&data, at: swiftTextOffset + 0x34, 0x927D_9D08)
        // Pre-existing 0x1f60 alignment AND (add x8, x8, #7) -> must be ignored
        writeUInt32(&data, at: swiftTextOffset + 0x38, 0x9100_1D08)
        writeUInt32(&data, at: swiftTextOffset + 0x3C, 0x927D_8108)

        if let extraDylibInstallName {
            writeMachODylib(
                into: &data,
                headerOffset: 0xE000,
                installName: extraDylibInstallName,
                sections: [
                    ("__TEXT", "__text", baseVA + 0xE800, 0x40),
                ]
            )
        }

        // 4. CS_SuperBlob + CS_CodeDirectory
        writeCodeSignature(into: &data)
        return BinaryImage(data: data)
    }

    private func writeConstCluster(into data: inout Data, rwDataMaskOffset: UInt64) {
        writeUInt64(&data, at: rwDataMaskOffset, 0x0000_07FF_FFFF_FFF8)
        writeUInt64(&data, at: rwDataMaskOffset + 0x08, 0)
        writeUInt64(&data, at: rwDataMaskOffset + 0x10, 0)
        writeUInt64(&data, at: rwDataMaskOffset + 0x18, 0)
        writeUInt64(&data, at: rwDataMaskOffset + 0x20, 0)
        writeUInt64(&data, at: rwDataMaskOffset + 0x28, 0x0000_07FF_FFFF_FFF8)
        writeUInt64(&data, at: rwDataMaskOffset + 0x30, 1) // magic_mask
        writeUInt64(&data, at: rwDataMaskOffset + 0x38, 1) // magic_value
        writeUInt64(&data, at: rwDataMaskOffset + 0x40, 2) // swift_stable_abi_bit
        writeUInt64(&data, at: rwDataMaskOffset + 0x78, 0x0F00_FFFF_FFFF_FFFF)
    }

    private func writeMachODylib(
        into data: inout Data,
        headerOffset: UInt64,
        installName: String,
        sections: [(segment: String, section: String, va: UInt64, size: UInt64)]
    ) {
        var nameBytes = Data(installName.utf8)
        nameBytes.append(0)
        while nameBytes.count % 8 != 0 {
            nameBytes.append(0)
        }
        let idCmdSize = UInt32(24 + nameBytes.count)
        let segCmdSize = UInt32(72 + sections.count * 80)
        let sizeofcmds = idCmdSize + segCmdSize

        writeUInt32(&data, at: headerOffset + 0, 0xFEED_FACF)
        writeUInt32(&data, at: headerOffset + 4, 0x0100_000C) // CPU_TYPE_ARM64
        writeUInt32(&data, at: headerOffset + 8, 0x8000_0002)
        writeUInt32(&data, at: headerOffset + 12, 6) // MH_DYLIB
        writeUInt32(&data, at: headerOffset + 16, 2)
        writeUInt32(&data, at: headerOffset + 20, sizeofcmds)

        let idOff = headerOffset + 32
        writeUInt32(&data, at: idOff + 0, 0x0D) // LC_ID_DYLIB
        writeUInt32(&data, at: idOff + 4, idCmdSize)
        writeUInt32(&data, at: idOff + 8, 24)
        data.replaceSubrange(
            Int(idOff + 24)..<Int(idOff + 24 + UInt64(nameBytes.count)),
            with: nameBytes
        )

        let segOff = idOff + UInt64(idCmdSize)
        writeUInt32(&data, at: segOff + 0, 0x19) // LC_SEGMENT_64
        writeUInt32(&data, at: segOff + 4, segCmdSize)
        writePaddedASCII(&data, at: segOff + 8, "__TEXT", count: 16)
        writeUInt64(&data, at: segOff + 24, baseVA + headerOffset)
        writeUInt64(&data, at: segOff + 32, 0x4000)
        writeUInt64(&data, at: segOff + 40, headerOffset)
        writeUInt64(&data, at: segOff + 48, 0x4000)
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
        let effectiveLimit = UInt64(codeLimitOverride ?? UInt32(codeSignatureOffset))
        let nCodeSlots = UInt32((codeSignatureOffset + pageSize - 1) / pageSize)
        let cdOffsetInSuperBlob: UInt64 = 20 // 12B SuperBlob + 1 * 8B BlobIndex
        let ident = Data("com.apple.dyld.subcache\0".utf8)
        let identOffset: UInt32 = 44
        let hashOffset: UInt32 = identOffset + UInt32(ident.count)
        let cdLength = hashOffset + nCodeSlots * 32
        let superBlobLength = UInt32(cdOffsetInSuperBlob) + cdLength

        let sb = codeSignatureOffset
        writeBEUInt32(&data, at: sb + 0, 0xFADE_0CC0)
        writeBEUInt32(&data, at: sb + 4, superBlobLength)
        writeBEUInt32(&data, at: sb + 8, 1) // count
        writeBEUInt32(&data, at: sb + 12, 0) // CSSLOT_CODEDIRECTORY
        writeBEUInt32(&data, at: sb + 16, UInt32(cdOffsetInSuperBlob))

        let cd = sb + cdOffsetInSuperBlob
        writeBEUInt32(&data, at: cd + 0, 0xFADE_0C02)
        writeBEUInt32(&data, at: cd + 4, cdLength)
        writeBEUInt32(&data, at: cd + 8, 0x20400)
        writeBEUInt32(&data, at: cd + 12, csFlags)
        writeBEUInt32(&data, at: cd + 16, hashOffset)
        writeBEUInt32(&data, at: cd + 20, identOffset)
        writeBEUInt32(&data, at: cd + 24, 0) // nSpecialSlots
        writeBEUInt32(&data, at: cd + 28, nCodeSlots)
        writeBEUInt32(&data, at: cd + 32, UInt32(effectiveLimit))
        data[Int(cd + 36)] = 32
        data[Int(cd + 37)] = hashType
        data[Int(cd + 38)] = 0
        data[Int(cd + 39)] = pageSizeLog2
        writeBEUInt32(&data, at: cd + 40, 0)
        data.replaceSubrange(
            Int(cd + UInt64(identOffset))..<Int(cd + UInt64(hashOffset)),
            with: ident
        )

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
        withUnsafeBytes(of: &little) {
            data.replaceSubrange(Int(offset)..<(Int(offset) + 4), with: $0)
        }
    }

    private func writeUInt64(_ data: inout Data, at offset: UInt64, _ value: UInt64) {
        var little = value.littleEndian
        withUnsafeBytes(of: &little) {
            data.replaceSubrange(Int(offset)..<(Int(offset) + 8), with: $0)
        }
    }

    private func writeBEUInt32(_ data: inout Data, at offset: UInt64, _ value: UInt32) {
        var big = value.bigEndian
        withUnsafeBytes(of: &big) {
            data.replaceSubrange(Int(offset)..<(Int(offset) + 4), with: $0)
        }
    }
}
