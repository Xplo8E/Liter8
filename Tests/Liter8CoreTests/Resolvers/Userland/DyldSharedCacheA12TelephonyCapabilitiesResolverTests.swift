import CryptoKit
import Foundation
import XCTest
@testable import Liter8Core

final class DyldSharedCacheA12TelephonyCapabilitiesResolverTests: XCTestCase {
    private static let real24B156Subcache19Path =
        "/Users/tretrauit/Documents/code/firmware-research/work-d331pap-hybrid27/hybrid-bundle/preboot-stage/Cryptexes/OS/System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64e.19"

    func testMonolithicResolvesAppliesAndLeavesSiblingsUntouched() throws {
        let builder = SyntheticTelCapsDSCBuilder()
        let (rxImage, _) = builder.build(splitLinkedit: false)
        let resolver = DyldSharedCacheA12TelephonyCapabilitiesResolver()

        let records = try resolver.resolve(in: rxImage)
        let csTramp = records.filter { $0.id.hasPrefix("dsc.telephonycapabilities.carrier-space.trampoline.") }
        let wmTramp = records.filter { $0.id.hasPrefix("dsc.telephonycapabilities.wireless-modem.trampoline.") }
        let csHook = try XCTUnwrap(records.first { $0.id == "dsc.telephonycapabilities.carrier-space.hook" })
        let wmHook = try XCTUnwrap(records.first { $0.id == "dsc.telephonycapabilities.wireless-modem.hook" })
        let csRecords = records.filter { $0.id.hasPrefix("dsc.codesignature.page-") }

        XCTAssertEqual(csTramp.count, 9)
        XCTAssertEqual(wmTramp.count, 9)
        XCTAssertEqual(csHook.offset, builder.dispatcherOffset(index: builder.carrierSpaceIndex))
        XCTAssertEqual(wmHook.offset, builder.dispatcherOffset(index: builder.wirelessModemIndex))
        XCTAssertEqual(csHook.originalWord, 0x5101_4810)
        XCTAssertEqual(wmHook.originalWord, 0x5101_4810)
        XCTAssertEqual(csRecords.count, 2) // page 2 (hooks) + page 3 (inter-dylib cave)
        XCTAssertEqual(records.count, 22)

        // Check trampoline logic instructions (0x4f..0x51 via sub+cmp+b.ls, 0x54 via cmp+b.eq, displaced sub #0x52, mov w0 #1, ret).
        XCTAssertEqual(csTramp[0].replacementWord, 0x5101_3C10)
        XCTAssertEqual(csTramp[1].replacementWord, 0x7100_0A1F)
        XCTAssertEqual(csTramp[2].replacementWord, 0x5400_00A9)
        XCTAssertEqual(csTramp[3].replacementWord, 0x7101_501F)
        XCTAssertEqual(csTramp[4].replacementWord, 0x5400_0060)
        XCTAssertEqual(csTramp[5].replacementWord, 0x5101_4810)
        XCTAssertEqual(csTramp[7].replacementWord, 0x5280_0020)
        XCTAssertEqual(csTramp[8].replacementWord, 0xD65F_03C0)

        let csResumeVA = builder.baseVA + csHook.offset + 4
        let csTramp5VA = builder.baseVA + csTramp[6].offset
        XCTAssertEqual(
            ARM64.directBranchTarget(instruction: try XCTUnwrap(csTramp[6].replacementWord), at: csTramp5VA),
            csResumeVA
        )
        XCTAssertEqual(
            ARM64.directBranchTarget(instruction: try XCTUnwrap(csHook.replacementWord), at: builder.baseVA + csHook.offset),
            builder.baseVA + csTramp[0].offset
        )

        let applied = try GuardedPatchApplier.apply(records, to: rxImage)
        XCTAssertTrue(applied.dispositions.values.allSatisfy { $0 == .applied })

        let patched = BinaryImage(data: applied.data)
        try assertAllCodeDirectorySlotsMatch(in: patched)

        // Unrelated sibling dispatchers (#0, #2, #4) and jump-table slots 0x54..0x58 must remain untouched.
        for siblingIdx in [0, 2, 4] {
            let off = builder.dispatcherOffset(index: siblingIdx)
            XCTAssertEqual(try patched.readUInt32(at: off), 0x5101_4810)
        }

        // Re-resolve and re-apply must be idempotent.
        let reresolved = try resolver.resolve(in: patched)
        XCTAssertEqual(reresolved, records)
        let reapplied = try GuardedPatchApplier.apply(reresolved, to: patched)
        XCTAssertEqual(reapplied.data, applied.data)
        XCTAssertTrue(reapplied.dispositions.values.allSatisfy { $0 == .alreadyApplied })
    }

    func testSplitLinkeditSubcacheDiscoveryAndNegativeCases() throws {
        let tmp = FileManager.default.temporaryDirectory
            .appendingPathComponent("liter8-telcaps-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmp) }

        let builder = SyntheticTelCapsDSCBuilder()
        let (rxImage, linkeditImage) = builder.build(splitLinkedit: true)
        let le = try XCTUnwrap(linkeditImage)
        let resolver = DyldSharedCacheA12TelephonyCapabilitiesResolver()

        // Without linkedit sibling, monolithic resolve(in:) must fail closed.
        XCTAssertThrowsError(try resolver.resolve(in: rxImage))

        let sub19URL = tmp.appendingPathComponent("dyld_shared_cache_arm64e.19")
        try rxImage.data.write(to: sub19URL)

        // Zero .dyldlinkedit siblings must fail closed.
        XCTAssertThrowsError(try resolver.resolve(in: rxImage, subcacheURL: sub19URL))

        // Unique .79.dyldlinkedit sibling must succeed.
        let sub79URL = tmp.appendingPathComponent("dyld_shared_cache_arm64e.79.dyldlinkedit")
        try le.data.write(to: sub79URL)
        let records = try resolver.resolve(in: rxImage, subcacheURL: sub19URL)
        XCTAssertEqual(records.count, 22)

        // Duplicate .dyldlinkedit sibling must fail closed (ambiguousAnchor).
        let sub80URL = tmp.appendingPathComponent("dyld_shared_cache_arm64e.80.dyldlinkedit")
        try le.data.write(to: sub80URL)
        assertThrows(try resolver.resolve(in: rxImage, subcacheURL: sub19URL)) { error in
            guard case PatchfinderError.ambiguousAnchor(_, count: 2) = error else {
                XCTFail("expected ambiguousAnchor(2), got \(error)")
                return
            }
        }
    }

    func testFailsClosedOnSemanticAndStateViolations() throws {
        let resolver = DyldSharedCacheA12TelephonyCapabilitiesResolver()

        // Missing dylib.
        var wrongName = SyntheticTelCapsDSCBuilder()
        wrongName.installName = "/usr/lib/libOther.dylib"
        assertThrows(try resolver.resolve(in: wrongName.build(splitLinkedit: false).0)) { error in
            guard case PatchfinderError.missingAnchor("/usr/lib/libTelephonyCapabilities.dylib") = error else {
                XCTFail("expected missingAnchor, got \(error)")
                return
            }
        }

        // Duplicate dylib.
        var dupDylib = SyntheticTelCapsDSCBuilder()
        dupDylib.duplicateDylib = true
        assertThrows(try resolver.resolve(in: dupDylib.build(splitLinkedit: false).0)) { error in
            guard case PatchfinderError.ambiguousAnchor("/usr/lib/libTelephonyCapabilities.dylib", count: 2) = error else {
                XCTFail("expected ambiguousAnchor(2), got \(error)")
                return
            }
        }

        // Missing export symbol.
        var missingExport = SyntheticTelCapsDSCBuilder()
        missingExport.omitWirelessModemExport = true
        XCTAssertThrowsError(try resolver.resolve(in: missingExport.build(splitLinkedit: false).0))

        // No-arg wrapper calling wrong dispatcher.
        var mismatchWrapper = SyntheticTelCapsDSCBuilder()
        mismatchWrapper.mismatchCarrierSpaceWrapper = true
        XCTAssertThrowsError(try resolver.resolve(in: mismatchWrapper.build(splitLinkedit: false).0))

        // Corroborating peer slot mismatch (0x5b n104 != 1).
        var badPeer = SyntheticTelCapsDSCBuilder()
        badPeer.tableOverrides[0x5B] = 0
        assertThrows(try resolver.resolve(in: badPeer.build(splitLinkedit: false).0)) { error in
            guard case PatchfinderError.preimageMismatch(let id, _, _, _) = error else {
                XCTFail("expected preimageMismatch, got \(error)")
                return
            }
            XCTAssertTrue(id.contains("peer.n104"))
        }

        // Unexpected n841 already returning 1.
        var badN841 = SyntheticTelCapsDSCBuilder()
        badN841.tableOverrides[0x54] = 1
        assertThrows(try resolver.resolve(in: badN841.build(splitLinkedit: false).0)) { error in
            guard case PatchfinderError.preimageMismatch(let id, _, _, _) = error else {
                XCTFail("expected preimageMismatch, got \(error)")
                return
            }
            XCTAssertTrue(id.contains("peer.n841"))
        }

        // Insufficient zero cave (filled with NOPs).
        var noCave = SyntheticTelCapsDSCBuilder()
        noCave.fillGapWithNops = true
        assertThrows(try resolver.resolve(in: noCave.build(splitLinkedit: false).0)) { error in
            guard case PatchfinderError.noCandidate = error else {
                XCTFail("expected noCandidate, got \(error)")
                return
            }
        }

        // Mixed state (only CarrierSpace hooked, WirelessModem clean).
        let cleanBuilder = SyntheticTelCapsDSCBuilder()
        let cleanImage = cleanBuilder.build(splitLinkedit: false).0
        let cleanRecords = try resolver.resolve(in: cleanImage)
        let appliedData = try GuardedPatchApplier.apply(cleanRecords, to: cleanImage).data

        var mixed = appliedData
        let wmHook = try XCTUnwrap(cleanRecords.first { $0.id == "dsc.telephonycapabilities.wireless-modem.hook" })
        mixed.replaceSubrange(Int(wmHook.offset)..<Int(wmHook.offset + 4), with: wmHook.originalBytes)
        assertThrows(try resolver.resolve(in: BinaryImage(data: mixed))) { error in
            guard case PatchfinderError.invalidFixture = error else {
                XCTFail("expected invalidFixture on mixed state, got \(error)")
                return
            }
        }

        // Corrupted trampoline word on already-applied image.
        var badTramp = appliedData
        let tramp0 = try XCTUnwrap(cleanRecords.first { $0.id == "dsc.telephonycapabilities.carrier-space.trampoline.0" })
        var nopLE = ARM64.nop.littleEndian
        withUnsafeBytes(of: &nopLE) { badTramp.replaceSubrange(Int(tramp0.offset)..<Int(tramp0.offset + 4), with: $0) }
        assertThrows(try resolver.resolve(in: BinaryImage(data: badTramp))) { error in
            guard case PatchfinderError.preimageMismatch(let id, _, _, _) = error else {
                XCTFail("expected preimageMismatch on corrupted trampoline, got \(error)")
                return
            }
            XCTAssertEqual(id, "dsc.telephonycapabilities.carrier-space.trampoline.0")
        }

        // Stale CS_CodeDirectory hash slot on already-applied image.
        var staleCS = appliedData
        let csRec = try XCTUnwrap(cleanRecords.first { $0.id.hasPrefix("dsc.codesignature.page-") })
        staleCS.replaceSubrange(Int(csRec.offset)..<Int(csRec.offset + 32), with: csRec.originalBytes)
        assertThrows(try resolver.resolve(in: BinaryImage(data: staleCS))) { error in
            guard case PatchfinderError.preimageMismatch(let id, _, _, _) = error else {
                XCTFail("expected preimageMismatch on stale CS slot, got \(error)")
                return
            }
            XCTAssertEqual(id, csRec.id)
        }
    }

    func testReal24B156Subcache19() throws {
        let sub19URL = URL(fileURLWithPath: Self.real24B156Subcache19Path)
        let sub79URL = sub19URL.deletingLastPathComponent()
            .appendingPathComponent("dyld_shared_cache_arm64e.79.dyldlinkedit")
        guard FileManager.default.fileExists(atPath: sub19URL.path),
              FileManager.default.fileExists(atPath: sub79URL.path)
        else {
            throw XCTSkip("local 24B156 dyld_shared_cache_arm64e.{19,79.dyldlinkedit} absent")
        }

        let image = try BinaryImage(contentsOf: sub19URL)
        let resolver = DyldSharedCacheA12TelephonyCapabilitiesResolver()

        // Split .19 must fail closed without its sibling .dyldlinkedit subcache.
        XCTAssertThrowsError(try resolver.resolve(in: image))

        let records = try resolver.resolve(in: image, subcacheURL: sub19URL)
        let csHook = try XCTUnwrap(records.first { $0.id == "dsc.telephonycapabilities.carrier-space.hook" })
        let wmHook = try XCTUnwrap(records.first { $0.id == "dsc.telephonycapabilities.wireless-modem.hook" })
        let csTramp = records.filter { $0.id.hasPrefix("dsc.telephonycapabilities.carrier-space.trampoline.") }
        let wmTramp = records.filter { $0.id.hasPrefix("dsc.telephonycapabilities.wireless-modem.trampoline.") }
        let csRecords = records.filter { $0.id.hasPrefix("dsc.codesignature.page-") }

        XCTAssertEqual(csTramp.count, 9)
        XCTAssertEqual(wmTramp.count, 9)
        XCTAssertEqual(csHook.offset, 0x5FF_6FA8)
        XCTAssertEqual(wmHook.offset, 0x5FF_7064)
        XCTAssertEqual(csRecords.count, 2)
        XCTAssertEqual(records.count, 22)

        // Confirm zero overlap with dsc-a12-baseband-boot-strategy on real .19.
        let bbRecords = try DyldSharedCacheA12BasebandBootStrategyResolver().resolve(in: image)
        let bbRanges = bbRecords.map { $0.offset..<($0.offset + UInt64($0.replacementBytes.count)) }
        for rec in records {
            let recRange = rec.offset..<(rec.offset + UInt64(rec.replacementBytes.count))
            XCTAssertFalse(
                bbRanges.contains(where: { $0.overlaps(recRange) }),
                "record \(rec.id) overlaps dsc-a12-baseband-boot-strategy"
            )
        }

        let applied = try GuardedPatchApplier.apply(records, to: image)
        let allApplied = applied.dispositions.values.allSatisfy { $0 == .applied }
        let allAlready = applied.dispositions.values.allSatisfy { $0 == .alreadyApplied }
        XCTAssertTrue(allApplied || allAlready)

        let patched = BinaryImage(data: applied.data)
        try assertAllCodeDirectorySlotsMatch(in: patched)

        // Sibling dispatchers (CellularPlanInfoInCloud, IntelligentConnectivity, CarrierOutageUserNotif) untouched.
        for untouched in [0x5FF_6EC0 as UInt64, 0x5FF_71E0, 0x5FF_729C] {
            XCTAssertEqual(try patched.readUInt32(at: untouched), 0x5101_4810)
        }

        let reresolved = try resolver.resolve(in: patched, subcacheURL: sub19URL)
        XCTAssertEqual(reresolved, records)
        let reapplied = try GuardedPatchApplier.apply(reresolved, to: patched)
        XCTAssertEqual(reapplied.data, applied.data)
        XCTAssertTrue(reapplied.dispositions.values.allSatisfy { $0 == .alreadyApplied })
    }

    // MARK: - Helpers

    private func assertAllCodeDirectorySlotsMatch(in image: BinaryImage) throws {
        let layout = try DyldSharedCacheLayout(image: image)
        let cd = layout.codeDirectory
        for pageIndex in 0..<Int(cd.nCodeSlots) {
            let start = UInt64(pageIndex) * cd.pageSize
            let end = min(start + cd.pageSize, cd.codeLimit)
            let page = try image.bytes(at: start, count: Int(end - start))
            let expected = Data(SHA256.hash(data: page))
            let slotOff = try cd.codeSlotOffset(forPage: pageIndex)
            let stored = try image.bytes(at: slotOff, count: Int(cd.hashSize))
            XCTAssertEqual(stored, expected, "CS_CodeDirectory mismatch on page \(pageIndex)")
        }
    }

    private func assertThrows<T>(
        _ expression: @autoclosure () throws -> T,
        _ verify: (Error) -> Void
    ) {
        do {
            _ = try expression()
            XCTFail("expected error to be thrown")
        } catch {
            verify(error)
        }
    }
}

// MARK: - Synthetic TelephonyCapabilities DSC Builder

private struct SyntheticTelCapsDSCBuilder {
    var installName = "/usr/lib/libTelephonyCapabilities.dylib"
    var duplicateDylib = false
    var omitWirelessModemExport = false
    var mismatchCarrierSpaceWrapper = false
    var fillGapWithNops = false
    var tableOverrides: [UInt32: UInt32] = [:]

    let baseVA: UInt64 = 0x1C84_00000
    let carrierSpaceIndex = 1 // deliberately not 0 (proves export-trie identity, not order)
    let wirelessModemIndex = 3

    private let headerOffset: UInt64 = 0x4000
    private let textOffset: UInt64 = 0x4400
    private let textSize: UInt64 = 0x2000
    private let dylibEndOffset: UInt64 = 0x8000 // leaves 0x8000..0x10000 inter-dylib zero gap
    private let codeSignatureOffset: UInt64 = 0x10000
    private let linkeditVM: UInt64 = 0x2DE1_D8000
    private let linkeditFO: UInt64 = 0x4000
    private let linkeditExportsOff: UInt64 = 0x4100

    func dispatcherOffset(index: Int) -> UInt64 {
        textOffset + 0x200 + UInt64(index) * 0x100
    }

    private func wrapperOffset(index: Int) -> UInt64 {
        dispatcherOffset(index: index) - 0x40
    }

    private func forProductOffset(index: Int) -> UInt64 {
        dispatcherOffset(index: index) + 0x3C
    }

    private func tableOffset(index: Int) -> UInt64 {
        textOffset + 0x900 + UInt64(index) * 0x240
    }

    func build(splitLinkedit: Bool) -> (BinaryImage, BinaryImage?) {
        let csAreaSize: UInt64 = 0x4000
        let totalSize = Int(codeSignatureOffset + csAreaSize)
        var data = Data(count: totalSize)

        let mappingOffset: UInt64 = 0x238
        data.replaceSubrange(0..<16, with: "dyld_v1  arm64e\0".utf8)
        writeUInt32(&data, at: 0x10, UInt32(mappingOffset))
        writeUInt32(&data, at: 0x14, splitLinkedit ? 1 : 2)
        writeUInt64(&data, at: 0x28, codeSignatureOffset)
        writeUInt64(&data, at: 0x30, csAreaSize)

        // map[0]: RX covering 0..<0xE000 (monolithic) or 0..<codeSignatureOffset (split)
        writeUInt64(&data, at: mappingOffset, baseVA)
        writeUInt64(&data, at: mappingOffset + 8, splitLinkedit ? codeSignatureOffset : 0xE000)
        writeUInt64(&data, at: mappingOffset + 16, 0)
        writeUInt32(&data, at: mappingOffset + 24, 5)
        writeUInt32(&data, at: mappingOffset + 28, 5)

        if !splitLinkedit {
            // map[1]: monolithic RO linkedit mapping (points at 0x10000..0x14000? Use 0x0E000..0x10000 inside codeLimit).
            let monoLinkeditFO: UInt64 = 0xE000
            writeUInt64(&data, at: mappingOffset + 32, linkeditVM)
            writeUInt64(&data, at: mappingOffset + 40, 0x2000)
            writeUInt64(&data, at: mappingOffset + 48, monoLinkeditFO)
            writeUInt32(&data, at: mappingOffset + 56, 1)
            writeUInt32(&data, at: mappingOffset + 60, 1)
        }

        let trie = buildExportsTrie()
        let exportsFileOff: UInt64 = splitLinkedit ? linkeditExportsOff : 0xE100
        let dylibLinkeditFO: UInt64 = splitLinkedit ? linkeditFO : 0xE000

        writeMachODylib(
            into: &data,
            headerOffset: headerOffset,
            installName: installName,
            textVM: baseVA + headerOffset,
            textFO: headerOffset,
            textSegSize: dylibEndOffset - headerOffset,
            textSectVA: baseVA + textOffset,
            textSectSize: textSize,
            linkeditVM: linkeditVM,
            linkeditSize: 0x2000,
            linkeditFO: dylibLinkeditFO,
            exportsOff: exportsFileOff,
            exportsSize: UInt64(trie.count)
        )

        // Emit 5 identical 15-word dispatchers with identical 137-entry jump tables.
        for i in 0..<5 {
            let wrapOff = wrapperOffset(index: i)
            let dispOff = dispatcherOffset(index: i)
            let fpOff = forProductOffset(index: i)
            let tblOff = tableOffset(index: i)

            let wrapDispTarget = (i == carrierSpaceIndex && mismatchCarrierSpaceWrapper)
                ? dispatcherOffset(index: 0)
                : dispOff
            // Minimal PACIBSP wrapper containing exactly one BL to dispatcher + RET.
            writeUInt32(&data, at: wrapOff + 0x00, 0xD503_237F)
            writeUInt32(&data, at: wrapOff + 0x04, ARM64.encodeDirectBranch(link: true, instructionOffset: baseVA + wrapOff + 0x04, target: baseVA + wrapDispTarget)!)
            writeUInt32(&data, at: wrapOff + 0x08, ARM64.ret)

            // 15-word dispatcher
            let tblVA = baseVA + tblOff
            let dispVA = baseVA + dispOff
            writeUInt32(&data, at: dispOff + 0x00, 0x5101_4810)
            writeUInt32(&data, at: dispOff + 0x04, 0x7102_221F)
            writeUInt32(&data, at: dispOff + 0x08, 0x5400_0168)
            writeUInt32(&data, at: dispOff + 0x0C, 0x5280_0020)
            writeUInt32(&data, at: dispOff + 0x10, 0xF102_221F)
            writeUInt32(&data, at: dispOff + 0x14, 0x9A9F_9210)
            writeUInt32(&data, at: dispOff + 0x18, ARM64.encodeADRP(register: 17, instructionOffset: dispVA + 0x18, target: tblVA)!)
            writeUInt32(&data, at: dispOff + 0x1C, ARM64.encodeAddImmediate(destination: 17, source: 17, immediate: UInt32(tblVA & 0xFFF))!)
            writeUInt32(&data, at: dispOff + 0x20, 0xB8B0_7A30)
            writeUInt32(&data, at: dispOff + 0x24, 0x1000_0011)
            writeUInt32(&data, at: dispOff + 0x28, 0x8B10_0230)
            writeUInt32(&data, at: dispOff + 0x2C, 0xD61F_0200)
            writeUInt32(&data, at: dispOff + 0x30, 0xD65F_03C0)
            writeUInt32(&data, at: dispOff + 0x34, 0x5280_0000)
            writeUInt32(&data, at: dispOff + 0x38, 0xD65F_03C0)

            // *ForProduct: tail branch to dispatcher
            writeUInt32(&data, at: fpOff, ARM64.encodeDirectBranch(link: false, instructionOffset: baseVA + fpOff, target: dispVA)!)

            // Jump table (0x89 entries, relative to dispVA + 36)
            for idx in 0..<0x89 {
                let product = UInt32(0x52 + idx)
                let defaultVal: UInt32 = [0x52, 0x53, 0x59, 0x5A, 0x5B, 0x5C, 0x5D].contains(product) ? 1 : 0
                let val = tableOverrides[product] ?? defaultVal
                let targetDelta: Int32 = (val == 1) ? 12 : 16
                writeUInt32(&data, at: tblOff + UInt64(idx * 4), UInt32(bitPattern: targetDelta))
            }
        }

        if fillGapWithNops {
            let endFill = splitLinkedit ? codeSignatureOffset : 0xE000
            for off in stride(from: dylibEndOffset, to: endFill, by: 4) {
                writeUInt32(&data, at: off, ARM64.nop)
            }
        }

        if duplicateDylib {
            writeMachODylib(
                into: &data,
                headerOffset: 0xC000,
                installName: installName,
                textVM: baseVA + 0xC000,
                textFO: 0xC000,
                textSegSize: 0x1000,
                textSectVA: baseVA + 0xC400,
                textSectSize: 0x40,
                linkeditVM: linkeditVM,
                linkeditSize: 0x2000,
                linkeditFO: dylibLinkeditFO,
                exportsOff: exportsFileOff,
                exportsSize: UInt64(trie.count)
            )
        }

        var splitImage: BinaryImage?
        if splitLinkedit {
            var leData = Data(count: 0x6000)
            leData.replaceSubrange(0..<16, with: "dyld_v1  arm64e\0".utf8)
            writeUInt32(&leData, at: 0x10, UInt32(mappingOffset))
            writeUInt32(&leData, at: 0x14, 1)
            writeUInt64(&leData, at: mappingOffset, linkeditVM)
            writeUInt64(&leData, at: mappingOffset + 8, 0x2000)
            writeUInt64(&leData, at: mappingOffset + 16, linkeditFO)
            writeUInt32(&leData, at: mappingOffset + 24, 1)
            writeUInt32(&leData, at: mappingOffset + 28, 1)
            leData.replaceSubrange(Int(linkeditExportsOff)..<(Int(linkeditExportsOff) + trie.count), with: trie)
            splitImage = BinaryImage(data: leData)
        } else {
            data.replaceSubrange(Int(exportsFileOff)..<(Int(exportsFileOff) + trie.count), with: trie)
        }

        writeCodeSignature(into: &data)
        return (BinaryImage(data: data), splitImage)
    }

    private func buildExportsTrie() -> Data {
        // Build a flat root-level trie where each edge carries the full symbol name.
        var symbols: [(String, UInt64)] = [
            ("__ZN12capabilities2ct20supportsCarrierSpaceEv", wrapperOffset(index: carrierSpaceIndex) - headerOffset),
            ("__ZN12capabilities2ct30supportsCarrierSpaceForProductE16TelephonyProduct", forProductOffset(index: carrierSpaceIndex) - headerOffset),
        ]
        if !omitWirelessModemExport {
            symbols.append(("__ZN12capabilities2ct21supportsWirelessModemEv", wrapperOffset(index: wirelessModemIndex) - headerOffset))
            symbols.append(("__ZN12capabilities2ct31supportsWirelessModemForProductE16TelephonyProduct", forProductOffset(index: wirelessModemIndex) - headerOffset))
        }

        var root = Data()
        root.append(0) // terminalSize = 0
        root.append(UInt8(symbols.count))

        var children = Data()
        var edgeOffsets: [Int] = []
        // Encode children first after placeholder root size calculation.
        func encodeULEB(_ value: UInt64) -> [UInt8] {
            var v = value
            var out: [UInt8] = []
            repeat {
                var b = UInt8(v & 0x7F)
                v >>= 7
                if v != 0 { b |= 0x80 }
                out.append(b)
            } while v != 0
            return out
        }

        let childNodes: [Data] = symbols.map { _, relOff in
            let symBytes = encodeULEB(0) + encodeULEB(relOff)
            var node = Data()
            node.append(contentsOf: encodeULEB(UInt64(symBytes.count)))
            node.append(contentsOf: symBytes)
            node.append(0) // 0 children
            return node
        }

        // Fixed-point layout since child offset ULEB lengths may grow.
        var childStart = root.count + symbols.reduce(0) { $0 + $1.0.utf8.count + 2 }
        while true {
            var candidateRoot = Data([0, UInt8(symbols.count)])
            var cur = childStart
            edgeOffsets.removeAll()
            for (sym, _) in symbols.enumerated() {
                edgeOffsets.append(cur)
                candidateRoot.append(contentsOf: symbols[sym].0.utf8)
                candidateRoot.append(0)
                candidateRoot.append(contentsOf: encodeULEB(UInt64(cur)))
                cur += childNodes[sym].count
            }
            if candidateRoot.count == childStart {
                root = candidateRoot
                break
            }
            childStart = candidateRoot.count
        }
        for node in childNodes { children.append(node) }
        return root + children
    }

    private func writeMachODylib(
        into data: inout Data,
        headerOffset: UInt64,
        installName: String,
        textVM: UInt64,
        textFO: UInt64,
        textSegSize: UInt64,
        textSectVA: UInt64,
        textSectSize: UInt64,
        linkeditVM: UInt64,
        linkeditSize: UInt64,
        linkeditFO: UInt64,
        exportsOff: UInt64,
        exportsSize: UInt64
    ) {
        var nameBytes = Data(installName.utf8)
        nameBytes.append(0)
        while nameBytes.count % 8 != 0 { nameBytes.append(0) }
        let idCmdSize = UInt32(24 + nameBytes.count)
        let textSegCmdSize: UInt32 = 72 + 80
        let linkeditSegCmdSize: UInt32 = 72
        let exportsCmdSize: UInt32 = 16

        writeUInt32(&data, at: headerOffset + 0, 0xFEED_FACF)
        writeUInt32(&data, at: headerOffset + 4, 0x0100_000C)
        writeUInt32(&data, at: headerOffset + 8, 0x8000_0002)
        writeUInt32(&data, at: headerOffset + 12, 6)
        writeUInt32(&data, at: headerOffset + 16, 4)
        writeUInt32(&data, at: headerOffset + 20, idCmdSize + textSegCmdSize + linkeditSegCmdSize + exportsCmdSize)

        var off = headerOffset + 32
        writeUInt32(&data, at: off + 0, 0x0D)
        writeUInt32(&data, at: off + 4, idCmdSize)
        writeUInt32(&data, at: off + 8, 24)
        data.replaceSubrange(Int(off + 24)..<Int(off + 24 + UInt64(nameBytes.count)), with: nameBytes)
        off += UInt64(idCmdSize)

        writeUInt32(&data, at: off + 0, 0x19)
        writeUInt32(&data, at: off + 4, textSegCmdSize)
        writePaddedASCII(&data, at: off + 8, "__TEXT", count: 16)
        writeUInt64(&data, at: off + 24, textVM)
        writeUInt64(&data, at: off + 32, textSegSize)
        writeUInt64(&data, at: off + 40, textFO)
        writeUInt64(&data, at: off + 48, textSegSize)
        writeUInt32(&data, at: off + 56, 5)
        writeUInt32(&data, at: off + 60, 5)
        writeUInt32(&data, at: off + 64, 1)
        let sOff = off + 72
        writePaddedASCII(&data, at: sOff + 0, "__text", count: 16)
        writePaddedASCII(&data, at: sOff + 16, "__TEXT", count: 16)
        writeUInt64(&data, at: sOff + 32, textSectVA)
        writeUInt64(&data, at: sOff + 40, textSectSize)
        off += UInt64(textSegCmdSize)

        writeUInt32(&data, at: off + 0, 0x19)
        writeUInt32(&data, at: off + 4, linkeditSegCmdSize)
        writePaddedASCII(&data, at: off + 8, "__LINKEDIT", count: 16)
        writeUInt64(&data, at: off + 24, linkeditVM)
        writeUInt64(&data, at: off + 32, linkeditSize)
        writeUInt64(&data, at: off + 40, linkeditFO)
        writeUInt64(&data, at: off + 48, linkeditSize)
        writeUInt32(&data, at: off + 56, 1)
        writeUInt32(&data, at: off + 60, 1)
        writeUInt32(&data, at: off + 64, 0)
        off += UInt64(linkeditSegCmdSize)

        writeUInt32(&data, at: off + 0, 0x8000_0033)
        writeUInt32(&data, at: off + 4, exportsCmdSize)
        writeUInt32(&data, at: off + 8, UInt32(exportsOff))
        writeUInt32(&data, at: off + 12, UInt32(exportsSize))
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
