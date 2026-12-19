import Foundation
import Testing
@testable import Liter8Core

@Suite("KernelHybridIOSurfaceResolver")
struct KernelHybridIOSurfaceResolverTests {
    private static let textVMBase: UInt64 = 0xFFFF_FFF0_0700_4000
    private static let textFileOff: UInt64 = 0x1000
    private static let textSize: UInt64 = 0x4000 // enough for 2048 + 80 + 1024 words = 3152 * 4 = 0x3140
    private static let dataConstVMBase: UInt64 = 0xFFFF_FFF0_0701_0000
    private static let dataConstFileOff: UInt64 = 0x5000
    private static let dataConstSize: UInt64 = 0x3000

    private static let sel27Off: UInt64 = textFileOff + 0x100
    private static let sel28Off: UInt64 = textFileOff + 0x120
    private static let inner27Off: UInt64 = textFileOff + 0x160
    private static let inner28Off: UInt64 = textFileOff + 0x190
    private static let deniedOff: UInt64 = textFileOff + 0x1D0
    private static let sel31Off: UInt64 = textFileOff + 0x1F0
    private static let caveRunOff: UInt64 = textFileOff + 0x400
    private static let dispatchTableOff: UInt64 = dataConstFileOff + 0x100

    private static func appendUInt32(_ data: inout Data, _ value: UInt32) {
        var le = value.littleEndian
        data.append(Data(bytes: &le, count: 4))
    }

    private static func writeUInt32(_ data: inout Data, at off: UInt64, _ value: UInt32) {
        let i = Int(off)
        var le = value.littleEndian
        withUnsafeBytes(of: &le) { data.replaceSubrange(i..<(i + 4), with: $0) }
    }

    private static func writeUInt64(_ data: inout Data, at off: UInt64, _ value: UInt64) {
        let i = Int(off)
        var le = value.littleEndian
        withUnsafeBytes(of: &le) { data.replaceSubrange(i..<(i + 8), with: $0) }
    }

    private static func encodeB(from src: UInt64, to dst: UInt64) -> UInt32 {
        let delta = Int64(dst) - Int64(src)
        precondition(delta % 4 == 0)
        return 0x1400_0000 | UInt32(bitPattern: Int32((delta >> 2) & 0x03FF_FFFF))
    }

    private static func makeSyntheticImage(
        includeDuplicateTable: Bool = false,
        tamperDeniedStub: Bool = false,
        tamperInner27: Bool = false,
        tamperSel28: Bool = false,
        useChainedPtrs: Bool = false
    ) -> Data {
        var data = Data(count: Int(dataConstFileOff + dataConstSize))

        // mach_header_64 (2 LC_SEGMENT_64 commands = 144 bytes)
        writeUInt32(&data, at: 0, 0xFEED_FACF)
        writeUInt32(&data, at: 4, 0x0100_000C)
        writeUInt32(&data, at: 12, 2)
        writeUInt32(&data, at: 16, 2)
        writeUInt32(&data, at: 20, 144)

        func writeSeg(cmdOff: UInt64, name: String, vm: UInt64, fo: UInt64, size: UInt64, prot: UInt32) {
            writeUInt32(&data, at: cmdOff, 0x19)
            writeUInt32(&data, at: cmdOff + 4, 72)
            let nameBytes = Array(name.utf8)
            for (i, b) in nameBytes.enumerated() { data[Int(cmdOff) + 8 + i] = b }
            writeUInt64(&data, at: cmdOff + 24, vm)
            writeUInt64(&data, at: cmdOff + 32, size)
            writeUInt64(&data, at: cmdOff + 40, fo)
            writeUInt64(&data, at: cmdOff + 48, size)
            writeUInt32(&data, at: cmdOff + 56, prot)
            writeUInt32(&data, at: cmdOff + 60, prot)
        }
        writeSeg(cmdOff: 32, name: "__TEXT_EXEC", vm: textVMBase, fo: textFileOff, size: textSize, prot: 5)
        writeSeg(cmdOff: 104, name: "__DATA_CONST", vm: dataConstVMBase, fo: dataConstFileOff, size: dataConstSize, prot: 3)

        // Fill __TEXT_EXEC non-cave region with NOPs so only caveRunOff..+0x3600 is zero-filled.
        var cursor = textFileOff
        while cursor < caveRunOff {
            writeUInt32(&data, at: cursor, 0xD503_201F)
            cursor += 4
        }
        // Leave 0x3600 bytes (3456 words >= 3152) zero-filled from caveRunOff.
        cursor = caveRunOff + 0x3600
        while cursor < textFileOff + textSize {
            writeUInt32(&data, at: cursor, 0xD503_201F)
            cursor += 4
        }

        // sel[27] stub
        writeUInt32(&data, at: sel27Off, 0xD503_245F)
        writeUInt32(&data, at: sel27Off + 4, 0xF940_1841)
        writeUInt32(&data, at: sel27Off + 8, encodeB(from: sel27Off + 8, to: inner27Off))

        // sel[28] stub
        writeUInt32(&data, at: sel28Off, 0xD503_245F)
        writeUInt32(&data, at: sel28Off + 4, tamperSel28 ? 0xD503_201F : 0xF940_1048)
        writeUInt32(&data, at: sel28Off + 8, 0xB940_0101)
        writeUInt32(&data, at: sel28Off + 12, 0xF940_2C48)
        writeUInt32(&data, at: sel28Off + 16, 0x9101_8043)
        writeUInt32(&data, at: sel28Off + 20, 0xAA08_03E2)
        writeUInt32(&data, at: sel28Off + 24, encodeB(from: sel28Off + 24, to: inner28Off))

        // inner27
        writeUInt32(&data, at: inner27Off, 0xD503_237F)
        writeUInt32(&data, at: inner27Off + 4, tamperInner27 ? 0xB940_9821 : 0xB940_8821)

        // inner28
        writeUInt32(&data, at: inner28Off, 0xD503_237F)
        writeUInt32(&data, at: inner28Off + 20, 0x5280_1208)
        writeUInt32(&data, at: inner28Off + 24, 0xB900_0288)

        // deniedStub (kIOReturnNotPermitted = 0xe00002e2)
        writeUInt32(&data, at: deniedOff, 0xD503_245F)
        writeUInt32(&data, at: deniedOff + 4, tamperDeniedStub ? 0x5280_5840 : 0x5280_5C40)
        writeUInt32(&data, at: deniedOff + 8, 0x72BC_0000)
        writeUInt32(&data, at: deniedOff + 12, 0xD65F_03C0)

        // sel[31] stub
        writeUInt32(&data, at: sel31Off, 0xD503_245F)

        func encodePtr(_ fileOff: UInt64) -> UInt64 {
            if useChainedPtrs {
                return 0x8050_BCAD_0000_0000 | fileOff
            }
            return textVMBase + (fileOff - textFileOff)
        }

        func populateTable(at tableOff: UInt64) {
            func setEntry(_ idx: Int, fn: UInt64, si: UInt32, bi: UInt32, so: UInt32, bo: UInt32) {
                let off = tableOff + UInt64(idx) * 40
                writeUInt64(&data, at: off, encodePtr(fn))
                writeUInt32(&data, at: off + 8, si)
                writeUInt32(&data, at: off + 12, bi)
                writeUInt32(&data, at: off + 16, so)
                writeUInt32(&data, at: off + 20, bo)
            }
            setEntry(27, fn: sel27Off, si: 0, bi: 0x90, so: 0, bo: 0)
            setEntry(28, fn: sel28Off, si: 1, bi: 0, so: 0, bo: 0x90)
            setEntry(31, fn: sel31Off, si: 3, bi: 0, so: 0, bo: 0)
            setEntry(57 + 27, fn: sel27Off, si: 0, bi: 0x90, so: 0, bo: 0)
            setEntry(57 + 28, fn: deniedOff, si: 1, bi: 0, so: 0, bo: 0x90)
        }

        populateTable(at: dispatchTableOff)
        if includeDuplicateTable {
            populateTable(at: dispatchTableOff + 114 * 40 + 40)
        }
        return data
    }

    @Test("Resolves, applies, and stays idempotent on synthetic Mach-O (plain and chained pointers)")
    func resolveApplyAndIdempotency() throws {
        for useChained in [false, true] {
            let raw = Self.makeSyntheticImage(useChainedPtrs: useChained)
            let image = BinaryImage(data: raw)
            let resolver = KernelHybridIOSurfaceResolver()

            let records = try resolver.resolve(in: image)
            #expect(records.count == 85) // 3 dispatch sizes + 80 shim words + 2 entry branches

            let patchedData = try GuardedPatchApplier.apply(records, to: image).data
            let patchedImage = BinaryImage(data: patchedData)

            // Dispatch sizes updated: sel[27]=0xa0, restr[27]=0xa0, sel[28]=0xa0; restr[28] stays 0x90.
            #expect(try patchedImage.readUInt32(at: Self.dispatchTableOff + 27 * 40 + 12) == 0xA0)
            #expect(try patchedImage.readUInt32(at: Self.dispatchTableOff + 84 * 40 + 12) == 0xA0)
            #expect(try patchedImage.readUInt32(at: Self.dispatchTableOff + 28 * 40 + 20) == 0xA0)
            #expect(try patchedImage.readUInt32(at: Self.dispatchTableOff + 85 * 40 + 20) == 0x90)

            // BTI C preserved at both stub heads.
            #expect(try patchedImage.readUInt32(at: Self.sel27Off) == 0xD503_245F)
            #expect(try patchedImage.readUInt32(at: Self.sel28Off) == 0xD503_245F)

            // Re-resolving patched image returns identical records and applying is idempotent.
            let rerun = try resolver.resolve(in: patchedImage)
            #expect(rerun == records)
            let repatched = try GuardedPatchApplier.apply(rerun, to: patchedImage).data
            #expect(repatched == patchedData)

            // Spot-check key shim invariants:
            // - stp xzr, xzr, [sp, #0x70] and [sp, #0x80] (0xA9077FFF / 0xA9087FFF, zeroing full tail)
            // - and x12, x12, #0x3ffff (0x9240458C)
            // - mov w9, #0xa0 (0x52801409) in get_bulk output size writeback
            let cave = Self.caveRunOff + 2048 * 4
            #expect(try patchedImage.readUInt32(at: cave + 9 * 4) == 0xA907_7FFF)
            #expect(try patchedImage.readUInt32(at: cave + 10 * 4) == 0xA908_7FFF)
            #expect(try patchedImage.readUInt32(at: cave + 21 * 4) == 0x9240_458C)
            #expect(try patchedImage.readUInt32(at: cave + (33 + 38) * 4) == 0x5280_1409)
        }
    }

    @Test("Fails closed on ambiguous table, tampered stubs, or mixed state")
    func negativeGuards() throws {
        let resolver = KernelHybridIOSurfaceResolver()

        #expect(throws: (any Error).self) {
            try resolver.resolve(in: BinaryImage(data: Self.makeSyntheticImage(includeDuplicateTable: true)))
        }
        #expect(throws: (any Error).self) {
            try resolver.resolve(in: BinaryImage(data: Self.makeSyntheticImage(tamperDeniedStub: true)))
        }
        #expect(throws: (any Error).self) {
            try resolver.resolve(in: BinaryImage(data: Self.makeSyntheticImage(tamperInner27: true)))
        }
        #expect(throws: (any Error).self) {
            try resolver.resolve(in: BinaryImage(data: Self.makeSyntheticImage(tamperSel28: true)))
        }

        // Mixed state: sel[27].bi flipped to 0xa0 while stubs remain stock.
        var mixed = Self.makeSyntheticImage()
        Self.writeUInt32(&mixed, at: Self.dispatchTableOff + 27 * 40 + 12, 0xA0)
        #expect(throws: (any Error).self) {
            try resolver.resolve(in: BinaryImage(data: mixed))
        }

        // Corrupt one cave word after patching -> must fail closed.
        let clean = Self.makeSyntheticImage()
        let records = try resolver.resolve(in: BinaryImage(data: clean))
        var corrupted = try GuardedPatchApplier.apply(records, to: BinaryImage(data: clean)).data
        Self.writeUInt32(&corrupted, at: Self.caveRunOff + 2048 * 4 + 21 * 4, 0xD503_201F)
        #expect(throws: (any Error).self) {
            try resolver.resolve(in: BinaryImage(data: corrupted))
        }
    }

    @Test("Exact 22H390 kernelcache resolves cleanly, stays idempotent, and is disjoint from sibling hybrid resolvers")
    func exact22H390Disjointness() throws {
        let kcPath = "/Users/tretrauit/Documents/code/firmware-research/22H390/22H390__iPhone11,6/kernelcache.release.iPhone11,2_4_6"
        guard FileManager.default.fileExists(atPath: kcPath) else {
            return
        }
        let raw = try Data(contentsOf: URL(fileURLWithPath: kcPath))
        let image = BinaryImage(data: raw)
        let resolver = KernelHybridIOSurfaceResolver()

        let records = try resolver.resolve(in: image)
        #expect(records.count == 85)

        // Verify strict non-overlap against every sibling hybrid resolver.
        let siblings: [(String, [PatchRecord])] = [
            ("sysctl", try KernelHybridSysctlResolver().resolve(in: image)),
            ("iomfb", try KernelHybridIOMFBResolver().resolve(in: image)),
            ("hidevent", try KernelHybridHIDEventResolver().resolve(in: image)),
            ("iogpu", try KernelHybridIOGPUResolver().resolve(in: image)),
            ("privgrant", try KernelHybridPrivGrantResolver().resolve(in: image)),
            ("aks", try KernelHybridAKSPassthroughResolver().resolve(in: image)),
            ("skywalk", try KernelHybridSkywalkSchemaResolver().resolve(in: image)),
            ("skywalk-metadata", try KernelHybridSkywalkMetadataResolver().resolve(in: image)),
            ("posixspawn", try KernelHybridPosixSpawnResolver().resolve(in: image)),
            ("corecapture", try KernelHybridCoreCaptureResolver().resolve(in: image)),
            ("batterypack", try KernelHybridBatteryPackResolver().resolve(in: image)),
            ("workloop-flag", try KernelHybridWorkloopFlagResolver().resolve(in: image)),
        ]
        let ourRanges = records.map { $0.offset..<(UInt64($0.offset) + UInt64($0.originalBytes.count)) }
        for (siblingName, siblingRecords) in siblings {
            for s in siblingRecords {
                let sRange = s.offset..<(UInt64(s.offset) + UInt64(s.originalBytes.count))
                for ours in ourRanges {
                    #expect(!ours.overlaps(sRange), "IOSurface patch \(ours) overlaps \(siblingName) \(s.id) \(sRange)")
                }
            }
        }

        // Apply + idempotent re-resolve on real 22H390.
        let patched = try GuardedPatchApplier.apply(records, to: image).data
        let patchedImage = BinaryImage(data: patched)
        let rerun = try resolver.resolve(in: patchedImage)
        #expect(rerun == records)
        let repatched = try GuardedPatchApplier.apply(rerun, to: patchedImage).data
        #expect(repatched == patched)
    }
}
