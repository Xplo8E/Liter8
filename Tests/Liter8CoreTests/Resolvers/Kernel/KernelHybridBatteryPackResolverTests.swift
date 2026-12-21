import XCTest
@testable import Liter8Core

final class KernelHybridBatteryPackResolverTests: XCTestCase {
    private static let real22H390Path =
        "/Users/tretrauit/Documents/code/firmware-research/22H390/22H390__iPhone11,6/kernelcache.release.iPhone11,2_4_6"
    private static let realBootRecordsPath =
        "/Users/tretrauit/Documents/code/firmware-research/work-d331pap-hybrid27/patch-records/boot-kernel.json"

    func testSyntheticResolvesAppliesAndReResolvesIdempotently() throws {
        let builder = SyntheticBatteryKernel()
        let image = try builder.buildImage()
        let resolver = KernelHybridBatteryPackResolver()

        let records = try resolver.resolve(in: image)
        XCTAssertEqual(records.count, 131)
        XCTAssertEqual(Set(records.map(\.offset)).count, records.count)

        let expectedCave = builder.longCaveOffset + KernelHybridBatteryPackResolver.headSlackWords * 4
        XCTAssertEqual(records[0].offset, expectedCave)
        XCTAssertEqual(records[0].id, "kernel.hybrid-battery-pack.shim.0")
        let shimCount = records.filter { $0.id.hasPrefix("kernel.hybrid-battery-pack.shim.") }.count
        XCTAssertEqual(shimCount, 126)
        XCTAssertEqual(UInt64(shimCount), KernelHybridBatteryPackResolver.shimWordCount)
        XCTAssertLessThanOrEqual(UInt64(shimCount), KernelHybridBatteryPackResolver.maxShimWords)
        XCTAssertEqual(records[126].id, "kernel.hybrid-battery-pack.asb-metaclass-ctor")
        XCTAssertEqual(records[127].id, "kernel.hybrid-battery-pack.aba-metaclass-ctor")
        XCTAssertEqual(records[128].id, "kernel.hybrid-battery-pack.asb-start-id")
        XCTAssertEqual(records[129].id, "kernel.hybrid-battery-pack.aba-start-packindex")
        XCTAssertEqual(records[130].id, "kernel.hybrid-battery-pack.batterydata-virtualtemp")

        // Verify inline NUL-terminated strings in the cave (bank/pack identifiers are no
        // longer published from start(), so PackID/BankID must be absent).
        let stringBytes = (107..<126).reduce(into: Data()) { $0.append(records[$1].replacementBytes) }
        for expected in ["AppleSmartBatteryPack\0", "AppleSmartBatteryBank\0", "ID\0", "PackIndex\0", "BankCount\0"] {
            XCTAssertNotNil(stringBytes.range(of: Data(expected.utf8)), "missing \(expected) in cave strings")
        }
        for removed in ["PackID\0", "BankID\0"] {
            XCTAssertNil(stringBytes.range(of: Data(removed.utf8)), "unexpected \(removed) in cave strings")
        }

        // Guarded apply succeeds.
        let first = try GuardedPatchApplier.apply(records, to: image)
        XCTAssertTrue(first.dispositions.values.allSatisfy { $0 == .applied })

        let patched = BinaryImage(data: first.data)
        // Re-resolve on patched image yields identical records and reports alreadyApplied.
        let again = try resolver.resolve(in: patched)
        XCTAssertEqual(again, records)
        let second = try GuardedPatchApplier.apply(again, to: patched)
        XCTAssertTrue(second.dispositions.values.allSatisfy { $0 == .alreadyApplied })
        XCTAssertEqual(second.data, first.data)
    }

    func testFailsClosedOnMissingKextDuplicateStringAndSmallKallocView() throws {
        let resolver = KernelHybridBatteryPackResolver()

        // Missing battery kext fileset entry.
        var noKext = SyntheticBatteryKernel()
        noKext.includeBatteryKext = false
        XCTAssertThrowsError(try resolver.resolve(in: noKext.buildImage()))

        // Duplicate "AppleSmartBattery" cstring.
        var dupStr = SyntheticBatteryKernel()
        dupStr.duplicateASBCString = true
        XCTAssertThrowsError(try resolver.resolve(in: dupStr.buildImage()))

        // Undersized kalloc_type_view (< 0x28).
        var smallView = SyntheticBatteryKernel()
        smallView.kallocViewSize = 0x20
        XCTAssertThrowsError(try resolver.resolve(in: smallView.buildImage()))

        // Insufficient zero run for headSlack + shim + tailReserve.
        var tinyCave = SyntheticBatteryKernel()
        tinyCave.caveWords = 100
        XCTAssertThrowsError(try resolver.resolve(in: tinyCave.buildImage()))
    }

    func testFailsClosedOnPartialPatchAndCorruptedCave() throws {
        let builder = SyntheticBatteryKernel()
        let image = try builder.buildImage()
        let resolver = KernelHybridBatteryPackResolver()
        let records = try resolver.resolve(in: image)
        let applied = try GuardedPatchApplier.apply(records, to: image)

        // Partial patch (revert only the ABA MetaClass hook).
        var partialAbaMeta = applied.data
        let abaMetaRec = try XCTUnwrap(records.first { $0.id == "kernel.hybrid-battery-pack.aba-metaclass-ctor" })
        partialAbaMeta.replaceSubrange(
            Int(abaMetaRec.offset)..<Int(abaMetaRec.offset + 4),
            with: abaMetaRec.originalBytes
        )
        XCTAssertThrowsError(try resolver.resolve(in: BinaryImage(data: partialAbaMeta)))

        // Partial patch (revert only the ABA hook).
        var partial = applied.data
        let abaRec = try XCTUnwrap(records.first { $0.id == "kernel.hybrid-battery-pack.aba-start-packindex" })
        partial.replaceSubrange(
            Int(abaRec.offset)..<Int(abaRec.offset + 4),
            with: abaRec.originalBytes
        )
        XCTAssertThrowsError(try resolver.resolve(in: BinaryImage(data: partial)))

        // Partial patch (revert only the BatteryData VirtualTemperature hook).
        var partialBD = applied.data
        let bdRec = try XCTUnwrap(records.first { $0.id == "kernel.hybrid-battery-pack.batterydata-virtualtemp" })
        partialBD.replaceSubrange(
            Int(bdRec.offset)..<Int(bdRec.offset + 4),
            with: bdRec.originalBytes
        )
        XCTAssertThrowsError(try resolver.resolve(in: BinaryImage(data: partialBD)))

        // Corrupted shim word in cave.
        var corrupt = applied.data
        let shimWordOff = Int(records[5].offset)
        corrupt.replaceSubrange(shimWordOff..<(shimWordOff + 4), with: Data([0x1F, 0x20, 0x03, 0xD5]))
        XCTAssertThrowsError(try resolver.resolve(in: BinaryImage(data: corrupt)))
    }

    func testFailsClosedOnMissingVirtualTempOrUnexpectedSetPropertyPrologue() throws {
        let resolver = KernelHybridBatteryPackResolver()

        var noVT = SyntheticBatteryKernel()
        noVT.includeVirtualTemperature = false
        XCTAssertThrowsError(try resolver.resolve(in: noVT.buildImage()))

        var badPrologue = SyntheticBatteryKernel()
        badPrologue.corruptSetPropertyPrologue = true
        XCTAssertThrowsError(try resolver.resolve(in: badPrologue.buildImage()))

        var dupSymLoad = SyntheticBatteryKernel()
        dupSymLoad.duplicateLoadedVirtualTempGlobal = true
        XCTAssertThrowsError(try resolver.resolve(in: dupSymLoad.buildImage()))

        var noPlane = SyntheticBatteryKernel()
        noPlane.includeIOServicePlane = false
        XCTAssertThrowsError(try resolver.resolve(in: noPlane.buildImage()))

        var noMetaCast = SyntheticBatteryKernel()
        noMetaCast.includeMetaCast = false
        XCTAssertThrowsError(try resolver.resolve(in: noMetaCast.buildImage()))
    }

    func testShimSlotStaysStrictlyBelowSkywalkSysctls() {
        // Exact emitted count, not a budget: the cave resolver reserves exactly this range.
        XCTAssertEqual(KernelHybridBatteryPackResolver.shimWordCount, 126)
        XCTAssertEqual(KernelHybridBatteryPackResolver.batteryDataShimWordCount, 33)
        XCTAssertLessThanOrEqual(KernelHybridBatteryPackResolver.shimWordCount, KernelHybridBatteryPackResolver.maxShimWords)
        // Even a shim at the hard ceiling must end at or before KernelHybridSkywalkSysctlsResolver's
        // 2560-word head slack, so an oversized shim can never overlap its code.
        XCTAssertLessThanOrEqual(
            KernelHybridBatteryPackResolver.headSlackWords + KernelHybridBatteryPackResolver.maxShimWords,
            2560
        )
        XCTAssertEqual(KernelHybridSkywalkSysctlsResolver.headSlackWords, 2560)
    }

    func testFailsClosedWhenCaveRangeIsAlreadyClaimed() throws {
        var claimed = SyntheticBatteryKernel()
        claimed.foreignBranchOffsetWithinSlotWords = 0
        XCTAssertThrowsError(try KernelHybridBatteryPackResolver().resolve(in: claimed.buildImage())) { error in
            XCTAssertTrue("\(error)".contains("reachable padding cave"), "unexpected error: \(error)")
        }

        // A branch landing past the emitted shim but inside the reserved slot still collides:
        // the slot is reserved exactly (shimWordCount), not just up to the emitted code.
        var claimedLate = SyntheticBatteryKernel()
        claimedLate.foreignBranchOffsetWithinSlotWords = KernelHybridBatteryPackResolver.shimWordCount - 1
        XCTAssertThrowsError(try KernelHybridBatteryPackResolver().resolve(in: claimedLate.buildImage()))

        // A branch past the reserved slot is not a collision.
        var outsideSlot = SyntheticBatteryKernel()
        outsideSlot.foreignBranchOffsetWithinSlotWords = KernelHybridBatteryPackResolver.shimWordCount
        XCTAssertNoThrow(try KernelHybridBatteryPackResolver().resolve(in: outsideSlot.buildImage()))
    }

    func testFailsClosedOnCorruptedHookPreimage() throws {
        let image = try SyntheticBatteryKernel().buildImage()
        let resolver = KernelHybridBatteryPackResolver()
        let records = try resolver.resolve(in: image)

        for id in [
            "kernel.hybrid-battery-pack.asb-start-id",
            "kernel.hybrid-battery-pack.aba-start-packindex",
            "kernel.hybrid-battery-pack.batterydata-virtualtemp",
        ] {
            let rec = try XCTUnwrap(records.first { $0.id == id })
            var corrupt = image.data
            corrupt.replaceSubrange(Int(rec.offset)..<Int(rec.offset + 4), with: Data([0x1F, 0x20, 0x03, 0xD5]))
            XCTAssertThrowsError(try resolver.resolve(in: BinaryImage(data: corrupt)), "\(id) accepted a corrupted preimage")
        }
    }

    func testReal22H390Kernelcache() throws {
        guard FileManager.default.fileExists(atPath: Self.real22H390Path) else {
            throw XCTSkip("Private 22H390 kernelcache not present at \(Self.real22H390Path)")
        }
        let image = try BinaryImage(contentsOf: URL(fileURLWithPath: Self.real22H390Path))
        let resolver = KernelHybridBatteryPackResolver()
        let records = try resolver.resolve(in: image)
        XCTAssertEqual(records.count, 131)
        XCTAssertEqual(Set(records.map(\.offset)).count, 131)

        // Guarded apply + idempotent re-resolve/re-apply.
        let first = try GuardedPatchApplier.apply(records, to: image)
        XCTAssertTrue(first.dispositions.values.allSatisfy { $0 == .applied })
        let patched = BinaryImage(data: first.data)
        let reResolved = try resolver.resolve(in: patched)
        XCTAssertEqual(reResolved, records)
        let second = try GuardedPatchApplier.apply(reResolved, to: patched)
        XCTAssertTrue(second.dispositions.values.allSatisfy { $0 == .alreadyApplied })
        XCTAssertEqual(second.data, first.data)

        // Verify zero overlap with all 744 existing boot-hybrid-sep records if present.
        if FileManager.default.fileExists(atPath: Self.realBootRecordsPath) {
            let raw = try Data(contentsOf: URL(fileURLWithPath: Self.realBootRecordsPath))
            let obj = try JSONSerialization.jsonObject(with: raw) as? [[String: Any]]
                ?? ((try JSONSerialization.jsonObject(with: raw) as? [String: Any])?["records"] as? [[String: Any]])
                ?? []
            var existingRanges: [Range<UInt64>] = []
            for item in obj {
                if let id = item["id"] as? String, id.hasPrefix("kernel.hybrid-battery-pack.") {
                    continue
                }
                let off: UInt64
                if let num = item["offset"] as? NSNumber {
                    off = num.uint64Value
                } else if let str = item["offset"] as? String,
                          let parsed = UInt64(str.replacingOccurrences(of: "0x", with: ""), radix: 16) {
                    off = parsed
                } else {
                    continue
                }
                existingRanges.append(off..<(off + 4))
            }
            for rec in records {
                let recRange = rec.offset..<(rec.offset + UInt64(rec.replacementBytes.count))
                XCTAssertFalse(
                    existingRanges.contains(where: { $0.overlaps(recRange) }),
                    "Record \(rec.id) at \(rec.offset.hex) overlaps existing boot-kernel.json patch"
                )
            }
        }
    }
}

// MARK: - Minimal MH_FILESET synthetic builder

private struct SyntheticBatteryKernel {
    var includeBatteryKext = true
    var duplicateASBCString = false
    var includeVirtualTemperature = true
    var corruptSetPropertyPrologue = false
    var duplicateLoadedVirtualTempGlobal = false
    var includeIOServicePlane = true
    var includeMetaCast = true
    var kallocViewSize: UInt32 = 0xE8
    var caveWords = 3354
    /// Offset (in words) inside this resolver's reserved cave slot for a planted foreign
    /// branch, or `nil` for none. Models a sibling resolver (e.g. SkywalkSysctls) overlapping.
    var foreignBranchOffsetWithinSlotWords: UInt64?

    private let baseVA: UInt64 = 0xFFFF_FFF0_0700_0000
    private let kernelCStrOff: UInt64 = 0x0C00
    private let kernelCStrSize: UInt64 = 0x0200
    private let kernelExecOff: UInt64 = 0x1000
    private let kernelExecSize: UInt64 = 0x8000
    let longCaveOffset: UInt64 = 0x1800
    private let osMetaCtorOff: UInt64 = 0x1100
    private let osObjectNewOff: UInt64 = 0x1200
    private let setPropertySymOff: UInt64 = 0x1300
    private let internSymOff: UInt64 = 0x1400
    private let makePlaneOff: UInt64 = 0x1440
    private let ioSvcInitOff: UInt64 = 0x1580
    private let metaCastCStrOff: UInt64 = 0x1600

    private let kextCStrOff: UInt64 = 0xA000
    private let kextCStrSize: UInt64 = 0x200
    private let kextTextOff: UInt64 = 0xB000
    private let kextTextSize: UInt64 = 0x1000
    private let dataOff: UInt64 = 0xC000
    private let dataSize: UInt64 = 0x1000

    func buildImage() throws -> BinaryImage {
        let totalSize = 0xD000
        var buf = Data(count: totalSize)

        func writeU32(_ off: UInt64, _ val: UInt32) {
            var le = val.littleEndian
            withUnsafeBytes(of: &le) { buf.replaceSubrange(Int(off)..<Int(off + 4), with: $0) }
        }
        func writeU64(_ off: UInt64, _ val: UInt64) {
            var le = val.littleEndian
            withUnsafeBytes(of: &le) { buf.replaceSubrange(Int(off)..<Int(off + 8), with: $0) }
        }
        func writeCStr(_ off: UInt64, _ s: String) {
            let d = Data(s.utf8) + Data([0])
            buf.replaceSubrange(Int(off)..<Int(off + UInt64(d.count)), with: d)
        }
        func writeFixed16(_ off: UInt64, _ s: String) {
            let bytes = Array(s.utf8.prefix(16))
            buf.replaceSubrange(Int(off)..<Int(off + UInt64(bytes.count)), with: bytes)
        }
        func va(_ off: UInt64) -> UInt64 { baseVA + off }

        // Top-level MH_FILESET header (3 segments + 1 or 2 LC_FILESET_ENTRY).
        let filesetCount: UInt32 = includeBatteryKext ? 2 : 1
        let topNcmds: UInt32 = 3 + filesetCount
        writeU32(0, 0xFEED_FACF)
        writeU32(4, 0x0100_000C)
        writeU32(12, 0x0000_000C) // MH_FILESET
        writeU32(16, topNcmds)
        var cmdOff: UInt64 = 32

        // Segments covering __TEXT (0x0C00..0x1000), __TEXT_EXEC (0x1000..0xC000), and __DATA (0xC000..0xD000).
        writeU32(cmdOff, 0x19); writeU32(cmdOff + 4, 72)
        writeFixed16(cmdOff + 8, "__TEXT")
        writeU64(cmdOff + 24, va(0x0C00)); writeU64(cmdOff + 32, 0x0400)
        writeU64(cmdOff + 40, 0x0C00); writeU64(cmdOff + 48, 0x0400)
        cmdOff += 72

        writeU32(cmdOff, 0x19); writeU32(cmdOff + 4, 72)
        writeFixed16(cmdOff + 8, "__TEXT_EXEC")
        writeU64(cmdOff + 24, va(0x1000)); writeU64(cmdOff + 32, 0xB000)
        writeU64(cmdOff + 40, 0x1000); writeU64(cmdOff + 48, 0xB000)
        writeU32(cmdOff + 56, 5); writeU32(cmdOff + 60, 5) // maxprot/initprot = r-x
        cmdOff += 72

        writeU32(cmdOff, 0x19); writeU32(cmdOff + 4, 72)
        writeFixed16(cmdOff + 8, "__DATA")
        writeU64(cmdOff + 24, va(0xC000)); writeU64(cmdOff + 32, 0x1000)
        writeU64(cmdOff + 40, 0xC000); writeU64(cmdOff + 48, 0x1000)
        cmdOff += 72

        // LC_FILESET_ENTRY for com.apple.kernel (header at 0x9000).
        let kernHdrOff: UInt64 = 0x9000
        let kernName = Data("com.apple.kernel\0".utf8)
        let kernCmdSize = UInt32((32 + kernName.count + 7) & ~7)
        writeU32(cmdOff, 0x8000_0035); writeU32(cmdOff + 4, kernCmdSize)
        writeU64(cmdOff + 8, va(kernHdrOff)); writeU64(cmdOff + 16, kernHdrOff); writeU32(cmdOff + 24, 32)
        buf.replaceSubrange(Int(cmdOff + 32)..<Int(cmdOff + 32 + UInt64(kernName.count)), with: kernName)
        cmdOff += UInt64(kernCmdSize)

        if includeBatteryKext {
            let kextHdrOff: UInt64 = 0x9400
            let kextName = Data("com.apple.driver.AppleSmartBatteryManagerEmbedded\0".utf8)
            let kextCmdSize = UInt32((32 + kextName.count + 7) & ~7)
            writeU32(cmdOff, 0x8000_0035); writeU32(cmdOff + 4, kextCmdSize)
            writeU64(cmdOff + 8, va(kextHdrOff)); writeU64(cmdOff + 16, kextHdrOff); writeU32(cmdOff + 24, 32)
            buf.replaceSubrange(Int(cmdOff + 32)..<Int(cmdOff + 32 + UInt64(kextName.count)), with: kextName)
            cmdOff += UInt64(kextCmdSize)
        }
        writeU32(20, UInt32(cmdOff - 32))

        // Inner com.apple.kernel Mach-O header with __TEXT,__cstring and __TEXT_EXEC,__text.
        writeU32(kernHdrOff, 0xFEED_FACF); writeU32(kernHdrOff + 16, 2); writeU32(kernHdrOff + 20, 304)
        var ks = kernHdrOff + 32
        writeU32(ks, 0x19); writeU32(ks + 4, 152); writeFixed16(ks + 8, "__TEXT")
        writeU64(ks + 24, va(kernelCStrOff)); writeU64(ks + 32, kernelCStrSize)
        writeU64(ks + 40, kernelCStrOff); writeU64(ks + 48, kernelCStrSize)
        writeU32(ks + 64, 1)
        writeFixed16(ks + 72, "__cstring"); writeFixed16(ks + 88, "__TEXT")
        writeU64(ks + 104, va(kernelCStrOff)); writeU64(ks + 112, kernelCStrSize)
        writeU32(ks + 120, UInt32(kernelCStrOff))
        ks += 152
        writeU32(ks, 0x19); writeU32(ks + 4, 152); writeFixed16(ks + 8, "__TEXT_EXEC")
        writeU64(ks + 24, va(kernelExecOff)); writeU64(ks + 32, kernelExecSize)
        writeU64(ks + 40, kernelExecOff); writeU64(ks + 48, kernelExecSize)
        writeU32(ks + 64, 1)
        writeFixed16(ks + 72, "__text"); writeFixed16(ks + 88, "__TEXT_EXEC")
        writeU64(ks + 104, va(kernelExecOff)); writeU64(ks + 112, kernelExecSize)
        writeU32(ks + 120, UInt32(kernelExecOff))

        let kIoSvcStrOff = kernelCStrOff + 0x00
        let kParentLinksOff = kernelCStrOff + 0x20
        let kChildLinksOff = kernelCStrOff + 0x40
        writeCStr(kIoSvcStrOff, "IOService")
        writeCStr(kParentLinksOff, "ParentLinks")
        writeCStr(kChildLinksOff, "ChildLinks")

        // Fill kernel __text outside the zero run with NOPs so the exact cave starts at longCaveOffset.
        for o in stride(from: kernelExecOff, to: kernelExecOff + kernelExecSize, by: 4) {
            if o < longCaveOffset || o >= longCaveOffset + UInt64(caveWords * 4) {
                writeU32(o, ARM64.nop)
            }
        }
        // Optional foreign branch into this resolver's reserved cave slot (see isUnclaimedCave).
        if let slotWord = foreignBranchOffsetWithinSlotWords {
            let branchOff = kernelExecOff + 0x500
            let target = va(longCaveOffset + (KernelHybridBatteryPackResolver.headSlackWords + slotWord) * 4)
            writeU32(branchOff, ARM64.encodeDirectBranch(link: false, instructionOffset: va(branchOff), target: target)!)
        }

        writeU32(osMetaCtorOff, 0xD503_237F) // pacibsp
        writeU32(osMetaCtorOff + 4, 0xD65F_0FFF)
        writeU32(osObjectNewOff, 0xD503_237F) // pacibsp
        writeU32(osObjectNewOff + 4, 0xD65F_0FFF)
        writeU32(internSymOff, 0xD503_237F) // pacibsp
        writeU32(internSymOff + 4, 0xD65F_0FFF)
        writeU32(setPropertySymOff + 0, corruptSetPropertyPrologue ? ARM64.nop : 0xD503_237F) // pacibsp
        writeU32(setPropertySymOff + 20, 0xB400_0061) // cbz x1, ...
        writeU32(setPropertySymOff + 24, 0xAA02_03F3) // mov x19, x2
        writeU32(setPropertySymOff + 28, 0xB400_0022) // cbz x2, ...

        // makePlane("IOService") -> gIOServicePlane global
        let ioServicePlaneGlobal = dataOff + 0x940
        writeU32(makePlaneOff + 0, 0xD503_237F)
        writeU32(makePlaneOff + 4, ARM64.encodeADRP(register: 1, instructionOffset: va(makePlaneOff + 4), target: va(kParentLinksOff))!)
        writeU32(makePlaneOff + 8, ARM64.encodeAddImmediate(destination: 1, source: 1, immediate: UInt32(va(kParentLinksOff) & 0xFFF))!)
        writeU32(makePlaneOff + 12, ARM64.encodeADRP(register: 1, instructionOffset: va(makePlaneOff + 12), target: va(kChildLinksOff))!)
        writeU32(makePlaneOff + 16, ARM64.encodeAddImmediate(destination: 1, source: 1, immediate: UInt32(va(kChildLinksOff) & 0xFFF))!)
        writeU32(makePlaneOff + 20, 0xD65F_0FFF)
        if includeIOServicePlane {
            writeU32(ioSvcInitOff + 0, ARM64.encodeADRP(register: 0, instructionOffset: va(ioSvcInitOff + 0), target: va(kIoSvcStrOff))!)
            writeU32(ioSvcInitOff + 4, ARM64.encodeAddImmediate(destination: 0, source: 0, immediate: UInt32(va(kIoSvcStrOff) & 0xFFF))!)
            writeU32(ioSvcInitOff + 8, ARM64.encodeDirectBranch(link: true, instructionOffset: va(ioSvcInitOff + 8), target: va(makePlaneOff))!)
            writeU32(ioSvcInitOff + 12, ARM64.encodeADRP(register: 8, instructionOffset: va(ioSvcInitOff + 12), target: va(ioServicePlaneGlobal))!)
            let gStrImm = UInt32((va(ioServicePlaneGlobal) & 0xFFF) / 8)
            writeU32(ioSvcInitOff + 16, 0xF900_0100 | (gStrImm << 10))
        }

        // OSMetaClassBase::metaCast(const char*) signature in kernel __text
        if includeMetaCast {
            writeU32(metaCastCStrOff + 0, 0xD503_237F)
            writeU32(metaCastCStrOff + 24, 0xAA00_03F4) // mov x20, x0
            writeU32(metaCastCStrOff + 28, 0xAA01_03E0) // mov x0, x1
            writeU32(metaCastCStrOff + 32, ARM64.encodeDirectBranch(link: true, instructionOffset: va(metaCastCStrOff + 32), target: va(internSymOff))!)
            writeU32(metaCastCStrOff + 100, 0xF2EB_06F1) // movk x17, #0x5837, lsl #48
            writeU32(metaCastCStrOff + 180, 0xF2FF_FF91) // movk x17, #0xfffc, lsl #48
        }

        guard includeBatteryKext else {
            return BinaryImage(data: buf)
        }

        // Inner battery kext Mach-O header with __TEXT,__cstring and __TEXT_EXEC,__text.
        let kextHdrOff: UInt64 = 0x9400
        writeU32(kextHdrOff, 0xFEED_FACF); writeU32(kextHdrOff + 16, 2); writeU32(kextHdrOff + 20, 304)
        var s = kextHdrOff + 32
        writeU32(s, 0x19); writeU32(s + 4, 152); writeFixed16(s + 8, "__TEXT")
        writeU64(s + 24, va(kextCStrOff)); writeU64(s + 32, kextCStrSize)
        writeU64(s + 40, kextCStrOff); writeU64(s + 48, kextCStrSize)
        writeU32(s + 64, 1)
        writeFixed16(s + 72, "__cstring"); writeFixed16(s + 88, "__TEXT")
        writeU64(s + 104, va(kextCStrOff)); writeU64(s + 112, kextCStrSize)
        writeU32(s + 120, UInt32(kextCStrOff))
        s += 152
        writeU32(s, 0x19); writeU32(s + 4, 152); writeFixed16(s + 8, "__TEXT_EXEC")
        writeU64(s + 24, va(kextTextOff)); writeU64(s + 32, kextTextSize)
        writeU64(s + 40, kextTextOff); writeU64(s + 48, kextTextSize)
        writeU32(s + 64, 1)
        writeFixed16(s + 72, "__text"); writeFixed16(s + 88, "__TEXT_EXEC")
        writeU64(s + 104, va(kextTextOff)); writeU64(s + 112, kextTextSize)
        writeU32(s + 120, UInt32(kextTextOff))

        // cstrings
        let asbStrOff = kextCStrOff + 0x00
        let abaStrOff = kextCStrOff + 0x20
        let ucStrOff = kextCStrOff + 0x40
        let wakeStrOff = kextCStrOff + 0x70
        let bdStrOff = kextCStrOff + 0xD0
        let vtStrOff = kextCStrOff + 0xF0
        writeCStr(asbStrOff, "AppleSmartBattery")
        if duplicateASBCString { writeCStr(kextCStrOff + 0xB0, "AppleSmartBattery") }
        writeCStr(abaStrOff, "AppleBatteryAuth")
        writeCStr(ucStrOff, "AppleSmartBatteryUserClient")
        writeCStr(wakeStrOff, "BatteryInvalidWakeSeconds")
        writeCStr(bdStrOff, "BatteryData")
        if includeVirtualTemperature { writeCStr(vtStrOff, "VirtualTemperature") }

        let bdSymGlobal = dataOff + 0x900
        let vtSymGlobal1 = dataOff + 0x908
        let vtSymGlobal2 = dataOff + 0x910

        // Data tables: metaVtabs, instance vtables, kalloc_type_view.
        let asbMetaVtab = dataOff + 0x000
        let abaMetaVtab = dataOff + 0x040
        let ucMetaVtab = dataOff + 0x080
        let asbVtab = dataOff + 0x100
        let abaVtab = dataOff + 0x400
        let asbMetaObj = dataOff + 0x700
        let abaMetaObj = dataOff + 0x740
        let ucMetaObj = dataOff + 0x780
        let superGot = dataOff + 0x7C0
        let kallocView = dataOff + 0x800
        writeU32(kallocView + 0x2C, kallocViewSize)

        let asbAllocOff = kextTextOff + 0x200
        let abaAllocOff = kextTextOff + 0x240
        let asbStartOff = kextTextOff + 0x300
        let abaStartOff = kextTextOff + 0x500
        let ucNewHelperOff = kextTextOff + 0x600
        let ucNewCallerOff = kextTextOff + 0x640

        writeU64(asbMetaVtab, va(asbAllocOff))
        writeU64(abaMetaVtab, va(abaAllocOff))
        writeU64(ucMetaVtab, va(asbAllocOff))
        writeU64(asbVtab + 86 * 8, va(asbStartOff))
        writeU64(abaVtab + 86 * 8, va(abaStartOff))

        func emitMetaCtor(at off: UInt64, meta: UInt64, nameOff: UInt64, size: UInt16, metaVtab: UInt64) {
            writeU32(off + 0, ARM64.encodeADRP(register: 0, instructionOffset: va(off + 0), target: va(meta))!)
            writeU32(off + 4, ARM64.encodeAddImmediate(destination: 0, source: 0, immediate: UInt32(va(meta) & 0xFFF))!)
            writeU32(off + 8, ARM64.encodeADRP(register: 1, instructionOffset: va(off + 8), target: va(nameOff))!)
            writeU32(off + 12, ARM64.encodeAddImmediate(destination: 1, source: 1, immediate: UInt32(va(nameOff) & 0xFFF))!)
            writeU32(off + 16, ARM64.encodeADRP(register: 2, instructionOffset: va(off + 16), target: va(superGot))!)
            let ldrImm = UInt32((va(superGot) & 0xFFF) / 8)
            writeU32(off + 20, 0xF940_0042 | (ldrImm << 10))
            writeU32(off + 24, ARM64.encodeMOVZ32(destination: 3, immediate: size)!)
            writeU32(off + 28, ARM64.encodeDirectBranch(link: true, instructionOffset: va(off + 28), target: va(osMetaCtorOff))!)
            let mvMinus10 = va(metaVtab) - 0x10
            writeU32(off + 32, ARM64.encodeADRP(register: 16, instructionOffset: va(off + 32), target: mvMinus10)!)
            writeU32(off + 36, ARM64.encodeAddImmediate(destination: 16, source: 16, immediate: UInt32(mvMinus10 & 0xFFF))!)
            writeU32(off + 40, 0x9100_4210)
            writeU32(off + 44, 0xAA00_03F1)
            writeU32(off + 48, 0xF2F9_B431)
            writeU32(off + 52, 0xDAC1_0A30)
            writeU32(off + 56, 0xF900_0010)
        }

        emitMetaCtor(at: kextTextOff + 0x00, meta: asbMetaObj, nameOff: asbStrOff, size: 0x250, metaVtab: asbMetaVtab)
        emitMetaCtor(at: kextTextOff + 0x60, meta: abaMetaObj, nameOff: abaStrOff, size: 0x110, metaVtab: abaMetaVtab)
        emitMetaCtor(at: kextTextOff + 0xC0, meta: ucMetaObj, nameOff: ucStrOff, size: 0xE8, metaVtab: ucMetaVtab)

        // alloc() stubs followed immediately by vtable store.
        func emitAllocAndVtab(at off: UInt64, vtab: UInt64) {
            let vMinus10 = va(vtab) - 0x10
            writeU32(off + 0, 0xD503_245F) // bti c
            writeU32(off + 4, 0xD503_201F)
            writeU32(off + 8, ARM64.encodeADRP(register: 16, instructionOffset: va(off + 8), target: vMinus10)!)
            writeU32(off + 12, ARM64.encodeAddImmediate(destination: 16, source: 16, immediate: UInt32(vMinus10 & 0xFFF))!)
            writeU32(off + 16, 0x9100_4210)
            writeU32(off + 20, 0xAA00_03F1)
            writeU32(off + 24, 0xF2F9_B431)
            writeU32(off + 28, 0xDAC1_0A30)
            writeU32(off + 32, 0xF900_0010)
        }
        emitAllocAndVtab(at: asbAllocOff, vtab: asbVtab)
        emitAllocAndVtab(at: abaAllocOff, vtab: abaVtab)

        // AppleSmartBattery::start
        writeU32(asbStartOff + 0, 0xD503_237F) // pacibsp
        writeU32(asbStartOff + 4, 0xF2E7_8D11) // movk x17, #0x3c68, lsl #48
        writeU32(asbStartOff + 8, 0xD73F_0911) // blraa x8, x17
        writeU32(asbStartOff + 12, 0x3400_07E0) // cbz w0, fail
        writeU32(asbStartOff + 16, 0x7904_327F) // strh wzr, [x19, #0x218]  (hook site!)
        writeU32(asbStartOff + 20, ARM64.encodeADRP(register: 1, instructionOffset: va(asbStartOff + 20), target: va(wakeStrOff))!)
        writeU32(asbStartOff + 24, ARM64.encodeAddImmediate(destination: 1, source: 1, immediate: UInt32(va(wakeStrOff) & 0xFFF))!)
        writeU32(asbStartOff + 28, 0x5280_0403) // mov w3, #32
        writeU32(asbStartOff + 32, 0xF2E2_7ED1) // movk x17, #0x13f6, lsl #48
        writeU32(asbStartOff + 36, 0xD73F_0911) // blraa x8, x17

        // AppleBatteryAuth::start
        writeU32(abaStartOff + 0, 0xD503_237F) // pacibsp
        writeU32(abaStartOff + 4, 0xF940_0270) // ldr x16, [x19]  (hook site!)
        writeU32(abaStartOff + 8, 0xAA13_03F1)
        writeU32(abaStartOff + 12, 0xF2F9_B431)
        writeU32(abaStartOff + 16, 0xDAC1_1A30)
        writeU32(abaStartOff + 20, 0xAA10_03F1)
        writeU32(abaStartOff + 24, 0xDAC1_47F1)
        writeU32(abaStartOff + 28, 0xEB11_021F)
        writeU32(abaStartOff + 32, 0x5400_0040)
        writeU32(abaStartOff + 36, 0xD438_8E40)
        writeU32(abaStartOff + 40, 0x910A_8208)
        writeU32(abaStartOff + 44, 0xF941_5209)
        writeU32(abaStartOff + 48, 0xAA13_03E0)
        writeU32(abaStartOff + 52, 0x5280_0001)
        writeU32(abaStartOff + 56, 0xAA08_03F1)
        writeU32(abaStartOff + 60, 0xF2EF_AB31)
        writeU32(abaStartOff + 64, 0xD73F_0931)

        // UserClient operator new helper + caller.
        writeU32(ucNewHelperOff + 0, 0xD503_245F)
        writeU32(ucNewHelperOff + 4, 0xAA00_03E1)
        writeU32(ucNewHelperOff + 8, ARM64.encodeADRP(register: 0, instructionOffset: va(ucNewHelperOff + 8), target: va(kallocView))!)
        writeU32(ucNewHelperOff + 12, ARM64.encodeAddImmediate(destination: 0, source: 0, immediate: UInt32(va(kallocView) & 0xFFF))!)
        writeU32(ucNewHelperOff + 16, ARM64.encodeDirectBranch(link: false, instructionOffset: va(ucNewHelperOff + 16), target: va(osObjectNewOff))!)

        writeU32(ucNewCallerOff + 0, ARM64.encodeMOVZ32(destination: 0, immediate: 0xE8)!)
        writeU32(ucNewCallerOff + 4, ARM64.encodeDirectBranch(link: true, instructionOffset: va(ucNewCallerOff + 4), target: va(ucNewHelperOff))!)

        // BatteryData / VirtualTemperature OSSymbol global initializers, loads, and setProperty callsite.
        func emitSymInit(at off: UInt64, cstrOff: UInt64, symGlobalOff: UInt64) {
            writeU32(off + 0, ARM64.encodeADRP(register: 0, instructionOffset: va(off + 0), target: va(cstrOff))!)
            writeU32(off + 4, ARM64.encodeAddImmediate(destination: 0, source: 0, immediate: UInt32(va(cstrOff) & 0xFFF))!)
            writeU32(off + 8, ARM64.encodeDirectBranch(link: true, instructionOffset: va(off + 8), target: va(internSymOff))!)
            writeU32(off + 12, ARM64.encodeADRP(register: 8, instructionOffset: va(off + 12), target: va(symGlobalOff))!)
            let strImm = UInt32((va(symGlobalOff) & 0xFFF) / 8)
            writeU32(off + 16, 0xF900_0100 | (strImm << 10))
        }
        emitSymInit(at: kextTextOff + 0x700, cstrOff: bdStrOff, symGlobalOff: bdSymGlobal)
        if includeVirtualTemperature {
            emitSymInit(at: kextTextOff + 0x720, cstrOff: vtStrOff, symGlobalOff: vtSymGlobal1)
            // Secondary write-only VirtualTemperature global (disambiguated by ADRP+LDR load count).
            emitSymInit(at: kextTextOff + 0x740, cstrOff: vtStrOff, symGlobalOff: vtSymGlobal2)
            let vtLdrImm1 = UInt32((va(vtSymGlobal1) & 0xFFF) / 8)
            writeU32(kextTextOff + 0x760, ARM64.encodeADRP(register: 8, instructionOffset: va(kextTextOff + 0x760), target: va(vtSymGlobal1))!)
            writeU32(kextTextOff + 0x764, 0xF940_0101 | (vtLdrImm1 << 10))
            if duplicateLoadedVirtualTempGlobal {
                let vtLdrImm2 = UInt32((va(vtSymGlobal2) & 0xFFF) / 8)
                writeU32(kextTextOff + 0x770, ARM64.encodeADRP(register: 8, instructionOffset: va(kextTextOff + 0x770), target: va(vtSymGlobal2))!)
                writeU32(kextTextOff + 0x774, 0xF940_0101 | (vtLdrImm2 << 10))
            }
        }
        let bdLdrImm = UInt32((va(bdSymGlobal) & 0xFFF) / 8)
        let bdCallOff = kextTextOff + 0x780
        writeU32(bdCallOff + 0, 0xF940_0321 | (bdLdrImm << 10)) // ldr x1, [x25, #bdSymPageOff]
        writeU32(bdCallOff + 4, 0xAA14_03E0) // mov x0, x20
        writeU32(bdCallOff + 8, 0xAA13_03E2) // mov x2, x19
        writeU32(bdCallOff + 12, ARM64.encodeDirectBranch(link: true, instructionOffset: va(bdCallOff + 12), target: va(setPropertySymOff))!)

        // Single callsite in battery kext targeting OSMetaClassBase::metaCast(const char*).
        let mcCallOff = kextTextOff + 0x7A0
        writeU32(mcCallOff + 0, ARM64.encodeADRP(register: 1, instructionOffset: va(mcCallOff + 0), target: va(asbStrOff))!)
        writeU32(mcCallOff + 4, ARM64.encodeAddImmediate(destination: 1, source: 1, immediate: UInt32(va(asbStrOff) & 0xFFF))!)
        writeU32(mcCallOff + 8, 0xAA02_03E0)
        writeU32(mcCallOff + 12, ARM64.encodeDirectBranch(link: true, instructionOffset: va(mcCallOff + 12), target: va(metaCastCStrOff))!)

        return BinaryImage(data: buf)
    }
}
