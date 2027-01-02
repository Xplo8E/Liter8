import Foundation
import Testing
@testable import Liter8Core

@Suite("KernelHybridIOSurfaceSharedResolver")
struct KernelHybridIOSurfaceSharedResolverTests {
    private static let textVMBase: UInt64 = 0xFFFF_FFF0_09CD_0000
    private static let textFileOff: UInt64 = 0x1000
    private static let textSize: UInt64 = 0x2000

    private static let allocPairOff: UInt64 = textFileOff + 0x100
    private static let slabAllocOff: UInt64 = textFileOff + 0x200
    private static let bulkSitesOff: UInt64 = textFileOff + 0x400
    private static let tileSiteOff: UInt64 = textFileOff + 0x500
    private static let unrelatedArraySiteOff: UInt64 = textFileOff + 0x580
    private static let mapPairOff: UInt64 = textFileOff + 0x600
    private static let mapSlotOff: UInt64 = textFileOff + 0x700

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

    private static func encodeBL(from src: UInt64, to dst: UInt64) -> UInt32 {
        let delta = Int64(dst) - Int64(src)
        precondition(delta % 4 == 0)
        return 0x9400_0000 | UInt32(bitPattern: Int32((delta >> 2) & 0x03FF_FFFF))
    }

    private static func makeSyntheticImage(
        includeDuplicateAllocator: Bool = false,
        includeDuplicateMapPair: Bool = false,
        omitMapPair: Bool = false,
        tamperMapSlotMadd: Bool = false,
        omitTileSite: Bool = false,
        omitBulkSite: Bool = false,
        tamperSlabBzero: Bool = false,
        overrideMovW2: UInt32 = 0x5280_1702,
        overrideMovW5: UInt32 = 0x5280_1705
    ) -> Data {
        var data = Data(count: Int(textFileOff + textSize))
        writeUInt32(&data, at: 0, 0xFEED_FACF)
        writeUInt32(&data, at: 4, 0x0100_000C)
        writeUInt32(&data, at: 12, 2)
        writeUInt32(&data, at: 16, 1)
        writeUInt32(&data, at: 20, 72)

        // Single __TEXT_EXEC LC_SEGMENT_64
        writeUInt32(&data, at: 32, 0x19)
        writeUInt32(&data, at: 36, 72)
        for (i, b) in Array("__TEXT_EXEC".utf8).enumerated() { data[40 + i] = b }
        writeUInt64(&data, at: 56, textVMBase)
        writeUInt64(&data, at: 64, textSize)
        writeUInt64(&data, at: 72, textFileOff)
        writeUInt64(&data, at: 80, textSize)
        writeUInt32(&data, at: 88, 5)
        writeUInt32(&data, at: 92, 5)

        func writeAllocator(at base: UInt64) {
            writeUInt32(&data, at: base + 0, overrideMovW2) // mov w2, #0xb8
            writeUInt32(&data, at: base + 4, encodeBL(from: base + 4, to: slabAllocOff))
            writeUInt32(&data, at: base + 8, 0x5282_0009) // mov w9, #0x1000
            writeUInt32(&data, at: base + 12, 0xB900_2909) // str w9, [x8, #0x28]
            writeUInt32(&data, at: base + 16, 0xB900_2116) // str w22, [x8, #0x20]
            writeUInt32(&data, at: base + 20, 0x5280_0802) // mov w2, #0x40
            writeUInt32(&data, at: base + 24, encodeBL(from: base + 24, to: slabAllocOff))
        }
        writeAllocator(at: allocPairOff)
        if includeDuplicateAllocator {
            writeAllocator(at: allocPairOff + 0x90)
        }

        // slab_alloc body
        writeUInt32(&data, at: slabAllocOff + 0, 0x5288_0008) // mov w8, #0x4000
        writeUInt32(&data, at: slabAllocOff + 4, 0x9AD4_0908) // udiv x8, x8, x20
        writeUInt32(&data, at: slabAllocOff + 8, 0x9B14_2120) // madd x0, x9, x20, x8
        writeUInt32(&data, at: slabAllocOff + 12, tamperSlabBzero ? 0xD503_201F : 0xAA14_03E1) // mov x1, x20
        writeUInt32(&data, at: slabAllocOff + 16, encodeBL(from: slabAllocOff + 16, to: textFileOff + 0x300))

        // map_shared_pair + map_slot body
        func writeMapPair(at base: UInt64) {
            writeUInt32(&data, at: base + 0, 0xF940_7D00)  // ldr x0, [x8, #0xf8]
            writeUInt32(&data, at: base + 4, 0x5282_0024)  // mov w4, #0x1001
            writeUInt32(&data, at: base + 8, overrideMovW5) // mov w5, #0xb8/#0xd0
            writeUInt32(&data, at: base + 12, encodeBL(from: base + 12, to: mapSlotOff))
            writeUInt32(&data, at: base + 16, 0xF940_8100) // ldr x0, [x8, #0x100]
            writeUInt32(&data, at: base + 20, 0x5280_0805) // mov w5, #0x40
            writeUInt32(&data, at: base + 24, encodeBL(from: base + 24, to: mapSlotOff))
        }
        if !omitMapPair {
            writeMapPair(at: mapPairOff)
        }
        if includeDuplicateMapPair {
            writeMapPair(at: mapPairOff + 0x80)
        }
        writeUInt32(&data, at: mapSlotOff + 0, 0xAA05_03F4)  // mov x20, x5
        writeUInt32(&data, at: mapSlotOff + 4, 0xB940_2308)  // ldr w8, [x24, #0x20]
        writeUInt32(&data, at: mapSlotOff + 8, 0x2A19_03E9)  // mov w9, w25
        writeUInt32(&data, at: mapSlotOff + 12, tamperMapSlotMadd ? 0xD503_201F : 0x9B14_2128) // madd x8, x9, x20, x8
        writeUInt32(&data, at: mapSlotOff + 16, 0xF900_0128) // str x8, [x9]

        // bulkAttachments authenticated window (exercises q/x/d unaligned conversions, ldp w, stur, add+derived sub-offset)
        if !omitBulkSite {
            writeUInt32(&data, at: bulkSitesOff + 0, 0xF940_BE70) // ldr x16, [x19, #0x178]
            writeUInt32(&data, at: bulkSitesOff + 4, 0xF2F4_7371) // movk x17, #0xa39b, lsl #48
            writeUInt32(&data, at: bulkSitesOff + 8, 0xDAC1_1A30) // autda x16, x17
            writeUInt32(&data, at: bulkSitesOff + 12, 0x3D80_0E00) // str q0, [x16, #0x30] -> stur q0, [x16, #0x34]
            writeUInt32(&data, at: bulkSitesOff + 16, 0x9100_C208) // add x8, x16, #0x30 -> #0x34
            writeUInt32(&data, at: bulkSitesOff + 20, 0x3D80_0500) // str q0, [x8, #0x10] (derived; MUST stay untouched!)
            writeUInt32(&data, at: bulkSitesOff + 24, 0x3901_AA01) // strb w1, [x16, #0x6a] -> #0x6e
            writeUInt32(&data, at: bulkSitesOff + 28, 0xF900_3208) // str x8, [x16, #0x60] -> stur x8, [x16, #0x64]
            writeUInt32(&data, at: bulkSitesOff + 32, 0xFD40_3600) // ldr d0, [x16, #0x68] -> ldur d0, [x16, #0x6c]
            writeUInt32(&data, at: bulkSitesOff + 36, 0x2950_2A09) // ldp w9, w10, [x16, #0x80] -> #0x84
            writeUInt32(&data, at: bulkSitesOff + 40, 0xF808_C208) // stur x8, [x16, #0x8c] -> #0x90
            writeUInt32(&data, at: bulkSitesOff + 44, 0xB940_2208) // ldr w8, [x16, #0x20] (<0x30; MUST stay untouched!)
            writeUInt32(&data, at: bulkSitesOff + 48, 0xD65F_03C0) // ret
        }

        // compressedTileDataRegionMemoryUsed[p] window
        if !omitTileSite {
            writeUInt32(&data, at: tileSiteOff + 0, 0xF940_BE70) // ldr x16, [x19, #0x178]
            writeUInt32(&data, at: tileSiteOff + 4, 0xF2F4_7371) // movk x17, #0xa39b, lsl #48
            writeUInt32(&data, at: tileSiteOff + 8, 0xDAC1_1A30) // autda x16, x17
            writeUInt32(&data, at: tileSiteOff + 12, 0x9102_9208) // add x8, x16, #0xa4 -> #0xb8
            writeUInt32(&data, at: tileSiteOff + 16, 0xD65F_03C0) // ret
        }

        // Unrelated [x0, #0x2f0] array pointer reusing PAC tag 0xa39b (MUST be ignored)
        writeUInt32(&data, at: unrelatedArraySiteOff + 0, 0xF941_7810) // ldr x16, [x0, #0x2f0]
        writeUInt32(&data, at: unrelatedArraySiteOff + 4, 0xF2F4_7371) // movk x17, #0xa39b, lsl #48
        writeUInt32(&data, at: unrelatedArraySiteOff + 8, 0xDAC1_1A30) // autda x16, x17
        writeUInt32(&data, at: unrelatedArraySiteOff + 12, 0x9100_C208) // add x8, x16, #0x30 (MUST stay untouched!)
        writeUInt32(&data, at: unrelatedArraySiteOff + 16, 0xD65F_03C0) // ret

        return data
    }

    @Test("Resolves, shifts aligned and unaligned encodings, excludes derived/unrelated refs, and stays idempotent")
    func syntheticResolveApplyAndIdempotency() throws {
        let raw = Self.makeSyntheticImage()
        let image = BinaryImage(data: raw)
        let resolver = KernelHybridIOSurfaceSharedResolver()

        let records = try resolver.resolve(in: image)
        #expect(records.count == 10) // 1 alloc + 1 map-slot-size + 7 bulk + 1 tile

        let patchedData = try GuardedPatchApplier.apply(records, to: image).data
        let patched = BinaryImage(data: patchedData)

        #expect(try patched.readUInt32(at: Self.allocPairOff) == 0x5280_1A02) // mov w2, #0xd0
        #expect(try patched.readUInt32(at: Self.mapPairOff + 8) == 0x5280_1A05) // mov w5, #0xd0
        #expect(try patched.readUInt32(at: Self.bulkSitesOff + 12) == 0x3C83_4200) // stur q0, [x16, #0x34]
        #expect(try patched.readUInt32(at: Self.bulkSitesOff + 16) == 0x9100_D208) // add x8, x16, #0x34
        #expect(try patched.readUInt32(at: Self.bulkSitesOff + 20) == 0x3D80_0500) // derived untouched
        #expect(try patched.readUInt32(at: Self.bulkSitesOff + 24) == 0x3901_BA01) // strb w1, [x16, #0x6e]
        #expect(try patched.readUInt32(at: Self.bulkSitesOff + 28) == 0xF806_4208) // stur x8, [x16, #0x64]
        #expect(try patched.readUInt32(at: Self.bulkSitesOff + 32) == 0xFC46_C200) // ldur d0, [x16, #0x6c]
        #expect(try patched.readUInt32(at: Self.bulkSitesOff + 36) == 0x2950_AA09) // ldp w9, w10, [x16, #0x84]
        #expect(try patched.readUInt32(at: Self.bulkSitesOff + 40) == 0xF809_0208) // stur x8, [x16, #0x90]
        #expect(try patched.readUInt32(at: Self.bulkSitesOff + 44) == 0xB940_2208) // header <0x30 untouched
        #expect(try patched.readUInt32(at: Self.tileSiteOff + 12) == 0x9102_E208) // add x8, x16, #0xb8
        #expect(try patched.readUInt32(at: Self.unrelatedArraySiteOff + 12) == 0x9100_C208) // [x0,#0x2f0] untouched

        // Idempotent re-resolution and re-application.
        let rerun = try resolver.resolve(in: patched)
        #expect(rerun == records)
        let repatched = try GuardedPatchApplier.apply(rerun, to: patched).data
        #expect(repatched == patchedData)
    }

    @Test("Fails closed on ambiguous allocator, missing anchors, tampered slab_alloc, or mixed state")
    func negativeGuards() throws {
        let resolver = KernelHybridIOSurfaceSharedResolver()

        #expect(throws: (any Error).self) {
            try resolver.resolve(in: BinaryImage(data: Self.makeSyntheticImage(includeDuplicateAllocator: true)))
        }
        #expect(throws: (any Error).self) {
            try resolver.resolve(in: BinaryImage(data: Self.makeSyntheticImage(includeDuplicateMapPair: true)))
        }
        #expect(throws: (any Error).self) {
            try resolver.resolve(in: BinaryImage(data: Self.makeSyntheticImage(omitMapPair: true)))
        }
        #expect(throws: (any Error).self) {
            try resolver.resolve(in: BinaryImage(data: Self.makeSyntheticImage(tamperMapSlotMadd: true)))
        }
        #expect(throws: (any Error).self) {
            try resolver.resolve(in: BinaryImage(data: Self.makeSyntheticImage(omitTileSite: true)))
        }
        #expect(throws: (any Error).self) {
            try resolver.resolve(in: BinaryImage(data: Self.makeSyntheticImage(omitBulkSite: true)))
        }
        #expect(throws: (any Error).self) {
            try resolver.resolve(in: BinaryImage(data: Self.makeSyntheticImage(tamperSlabBzero: true)))
        }

        // Mixed state: allocator flipped to 0xd0 while map stride / bulk sites remain stock.
        #expect(throws: (any Error).self) {
            try resolver.resolve(in: BinaryImage(data: Self.makeSyntheticImage(overrideMovW2: 0x5280_1A02, overrideMovW5: 0x5280_1A05)))
        }
        #expect(throws: (any Error).self) {
            try resolver.resolve(in: BinaryImage(data: Self.makeSyntheticImage(overrideMovW2: 0x5280_1A02, overrideMovW5: 0x5280_1705)))
        }
        #expect(throws: (any Error).self) {
            try resolver.resolve(in: BinaryImage(data: Self.makeSyntheticImage(overrideMovW2: 0x5280_1702, overrideMovW5: 0x5280_1A05)))
        }

        // Partial state: tile site left at +0xa4 (inside the forbidden [0xa8, 0xb8) gap) after patching,
        // and bulk site left at +0x30 (inside isMemoryRegionUsed slot [0x30, 0x34)) after patching.
        let clean = BinaryImage(data: Self.makeSyntheticImage())
        let records = try resolver.resolve(in: clean)
        let patchedClean = try GuardedPatchApplier.apply(records, to: clean).data
        var partialTile = patchedClean
        Self.writeUInt32(&partialTile, at: Self.tileSiteOff + 12, 0x9102_9208)
        #expect(throws: (any Error).self) {
            try resolver.resolve(in: BinaryImage(data: partialTile))
        }
        var partialBulk = patchedClean
        Self.writeUInt32(&partialBulk, at: Self.bulkSitesOff + 16, 0x9100_C208)
        #expect(throws: (any Error).self) {
            try resolver.resolve(in: BinaryImage(data: partialBulk))
        }
    }

    @Test("Exact 22H390 kernelcache resolves 77 disjoint records, stays idempotent, and rejects 24B156")
    func exact22H390And24B156() throws {
        let kc22Path = "/Users/tretrauit/Documents/code/firmware-research/22H390/22H390__iPhone11,6/kernelcache.release.iPhone11,2_4_6"
        guard FileManager.default.fileExists(atPath: kc22Path) else {
            return
        }
        let image = BinaryImage(data: try Data(contentsOf: URL(fileURLWithPath: kc22Path)))
        let resolver = KernelHybridIOSurfaceSharedResolver()
        let records = try resolver.resolve(in: image)
        #expect(records.count == 77) // 1 allocator + 1 map-slot-size + 73 bulk + 2 tile
        let mapRecord = records.first { $0.id == "kernel.hybrid-iosurface-shared.map-slot-size" }
        #expect(mapRecord != nil)
        #expect(mapRecord?.offset == 0x2CF_4A90)
        #expect(mapRecord?.originalBytes == Data([0x05, 0x17, 0x80, 0x52]))
        #expect(mapRecord?.replacementBytes == Data([0x05, 0x1A, 0x80, 0x52]))

        // Verify strict non-overlap against every existing hybrid resolver.
        let siblings: [(String, [PatchRecord])] = [
            ("iosurface", try KernelHybridIOSurfaceResolver().resolve(in: image)),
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
        let ourRanges = records.map { $0.offset..<($0.offset + UInt64($0.originalBytes.count)) }
        for (name, siblingRecords) in siblings {
            for s in siblingRecords {
                let sRange = s.offset..<(s.offset + UInt64(s.originalBytes.count))
                for ours in ourRanges {
                    #expect(!ours.overlaps(sRange), "IOSurfaceShared \(ours) overlaps \(name) \(s.id) \(sRange)")
                }
            }
        }

        // Apply + idempotent re-resolve on real 22H390.
        let patched = try GuardedPatchApplier.apply(records, to: image).data
        let patchedImage = BinaryImage(data: patched)
        let rerun = try resolver.resolve(in: patchedImage)
        #expect(rerun == records)
        #expect(try GuardedPatchApplier.apply(rerun, to: patchedImage).data == patched)

        // Confirm 24B156 kernelcache fails closed (already 0xd0 layout).
        let kc24Path = "/Users/tretrauit/Documents/code/firmware-research/24B156/cryptex-sys/extracted/kc24.bin"
        if FileManager.default.fileExists(atPath: kc24Path) {
            let image24 = BinaryImage(data: try Data(contentsOf: URL(fileURLWithPath: kc24Path)))
            #expect(throws: (any Error).self) {
                try resolver.resolve(in: image24)
            }
        }
    }
}
