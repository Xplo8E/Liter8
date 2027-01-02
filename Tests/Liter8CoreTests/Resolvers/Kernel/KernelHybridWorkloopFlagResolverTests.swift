import Foundation
import XCTest
@testable import Liter8Core

final class KernelHybridWorkloopFlagResolverTests: XCTestCase {
    private static let textVA: UInt64 = 0xFFFF_FFF0_0700_4000
    private static let dataConstVA: UInt64 = 0xFFFF_FFF0_0700_8000
    private static let dataConstFileOff: UInt64 = 0x4000
    private static let textExecVA: UInt64 = 0xFFFF_FFF0_0700_C000
    private static let textExecFileOff: UInt64 = 0x8000
    private static let textExecSize: UInt64 = 0x4000 // 4096 words (enough for 1792 + 28 + 1024)

    func testResolvesAppliesAndReResolvesIdempotentlyOnSyntheticKernel() throws {
        let raw = buildSyntheticKernel()
        let image = BinaryImage(data: raw)
        let resolver = KernelHybridWorkloopFlagResolver()

        let cleanRecords = try resolver.resolve(in: image)
        XCTAssertEqual(cleanRecords.count, 34)
        XCTAssertEqual(Set(cleanRecords.map(\.offset)).count, 34)

        let patchedData = try GuardedPatchApplier.apply(cleanRecords, to: image).data
        let patchedImage = BinaryImage(data: patchedData)

        let reResolved = try resolver.resolve(in: patchedImage)
        XCTAssertEqual(reResolved, cleanRecords)

        // Idempotent re-apply succeeds without modifying bytes.
        let reApplied = try GuardedPatchApplier.apply(reResolved, to: patchedImage).data
        XCTAssertEqual(reApplied, patchedData)

        // Spot-check key inline replacements against 24B156 kc24 encodings.
        let maskRec = try XCTUnwrap(cleanRecords.first { $0.id.hasSuffix(".wlupdate-sfflags-mask") })
        XCTAssertEqual(maskRec.originalBytes, Data(UInt32(0x1217_6908).littleEndianBytes))
        XCTAssertEqual(maskRec.replacementBytes, Data(UInt32(0x1216_6508).littleEndianBytes))

        let syncWaitRec = try XCTUnwrap(cleanRecords.first { $0.id.hasSuffix(".attach-syncwait-mask") })
        XCTAssertEqual(syncWaitRec.originalBytes, Data(UInt32(0x5280_120A).littleEndianBytes))
        XCTAssertEqual(syncWaitRec.replacementBytes, Data(UInt32(0x5280_520A).littleEndianBytes))
    }

    func testFailsClosedOnMissingAmbiguousCorruptMixedAndSmallCave() throws {
        let resolver = KernelHybridWorkloopFlagResolver()
        let base = buildSyntheticKernel()

        // 1. Missing kevent_register anchor.
        var missingAnchor = base
        writeUInt32(0xD503_201F, at: Int(Self.textExecFileOff + 0x100), in: &missingAnchor)
        XCTAssertThrowsError(try resolver.resolve(in: BinaryImage(data: missingAnchor)))

        // 2. Ambiguous duplicate kevent_register anchor pointing to a second sysfilt_ops address.
        var dupAnchor = base
        let src = Int(Self.textExecFileOff + 0x100)
        let dst = Int(Self.textExecFileOff + 0x180)
        dupAnchor.replaceSubrange(dst..<(dst + 36), with: dupAnchor[src..<(src + 36)])
        let altSysfiltVA = Self.dataConstVA + 0x110
        writeUInt32(0x9100_039C | (UInt32(altSysfiltVA & 0xFFF) << 10), at: dst + 24, in: &dupAnchor)
        XCTAssertThrowsError(try resolver.resolve(in: BinaryImage(data: dupAnchor)))

        // 3. Unexpected EVFILT_WORKLOOP filterops f_flags.
        var badFlags = base
        writeUInt32(0x0001_0001, at: Int(Self.dataConstFileOff + 0x200), in: &badFlags)
        XCTAssertThrowsError(try resolver.resolve(in: BinaryImage(data: badFlags)))

        // 4. Non-zero f_peek.
        var badPeek = base
        writeUInt64(0xFFFF_FFF0_0700_C200, at: Int(Self.dataConstFileOff + 0x200 + 64), in: &badPeek)
        XCTAssertThrowsError(try resolver.resolve(in: BinaryImage(data: badPeek)))

        // 5. Corrupted kn_sfflags clear mask in filt_wlupdate.
        var badMask = base
        writeUInt32(0xD503_201F, at: Int(Self.textExecFileOff + 0x520), in: &badMask)
        XCTAssertThrowsError(try resolver.resolve(in: BinaryImage(data: badMask)))

        // 6. Mixed state: apply full patch, then revert only wlupdate-sfflags-mask.
        let cleanRecords = try resolver.resolve(in: BinaryImage(data: base))
        var mixed = try GuardedPatchApplier.apply(cleanRecords, to: BinaryImage(data: base)).data
        let maskRec = try XCTUnwrap(cleanRecords.first { $0.id.hasSuffix(".wlupdate-sfflags-mask") })
        mixed.replaceSubrange(Int(maskRec.offset)..<Int(maskRec.offset + 4), with: maskRec.originalBytes)
        XCTAssertThrowsError(try resolver.resolve(in: BinaryImage(data: mixed)))

        // 7. Insufficient cave padding (break zero run).
        var noCave = base
        for off in stride(from: Int(Self.textExecFileOff + 0x900), to: Int(Self.textExecFileOff + Self.textExecSize), by: 0x1000) {
            writeUInt32(0xD503_201F, at: off, in: &noCave)
        }
        XCTAssertThrowsError(try resolver.resolve(in: BinaryImage(data: noCave)))
    }

    func testResolvesAndStaysDisjointOnReal22H390Kernelcache() throws {
        let kcPath = "/Users/tretrauit/Documents/code/firmware-research/22H390/22H390__iPhone11,6/kernelcache.release.iPhone11,2_4_6"
        guard FileManager.default.fileExists(atPath: kcPath) else {
            throw XCTSkip("Private 22H390 kernelcache not available at \(kcPath)")
        }

        let kcData = try Data(contentsOf: URL(fileURLWithPath: kcPath))
        let image = BinaryImage(data: kcData)
        let resolver = KernelHybridWorkloopFlagResolver()

        let wlRecords = try resolver.resolve(in: image)
        XCTAssertEqual(wlRecords.count, 34)
        XCTAssertEqual(Set(wlRecords.map(\.offset)).count, 34)

        // Verify full composed hybrid boot-kernel plan includes all 34 records with zero collisions.
        let fullPlanRecords = try KernelBootHybridSEPResolver().resolve(in: image)
        XCTAssertEqual(Set(fullPlanRecords.map(\.offset)).count, fullPlanRecords.count)
        let fullPlanOffsets = Set(fullPlanRecords.map(\.offset))
        let wlOffsets = Set(wlRecords.map(\.offset))
        XCTAssertTrue(
            wlOffsets.isSubset(of: fullPlanOffsets),
            "EVFILT_WORKLOOP patch missing from composed hybrid plan"
        )

        // Verify combined apply + idempotent re-resolve on patched 22H390 kernelcache.
        let patchedData = try GuardedPatchApplier.apply(fullPlanRecords, to: image).data
        let patchedImage = BinaryImage(data: patchedData)
        let reResolvedWL = try resolver.resolve(in: patchedImage)
        XCTAssertEqual(reResolvedWL, wlRecords)
        let reApplied = try GuardedPatchApplier.apply(reResolvedWL, to: patchedImage).data
        XCTAssertEqual(reApplied, patchedData)
    }

    // MARK: - Synthetic Kernel Builder

    private func buildSyntheticKernel() -> Data {
        let totalSize = Int(Self.textExecFileOff + Self.textExecSize)
        var data = Data(count: totalSize)

        // Mach-O 64-bit header: 3 LC_SEGMENT_64 commands (__TEXT, __DATA_CONST, __TEXT_EXEC with __text).
        let segSize = 72
        let sectSize = 80
        let sizeofcmds = UInt32(segSize * 3 + sectSize)
        writeUInt32(0xFEED_FACF, at: 0, in: &data) // MH_MAGIC_64
        writeUInt32(0x0100_000C, at: 4, in: &data) // CPU_TYPE_ARM64
        writeUInt32(0, at: 8, in: &data)
        writeUInt32(2, at: 12, in: &data)          // MH_EXECUTE
        writeUInt32(3, at: 16, in: &data)          // ncmds
        writeUInt32(sizeofcmds, at: 20, in: &data)
        writeUInt32(0, at: 24, in: &data)

        var pos = 32
        writeSegment(name: "__TEXT", vmaddr: Self.textVA, vmsize: 0x4000, fileoff: 0, filesize: 0x4000, maxprot: 5, initprot: 5, nsects: 0, at: pos, in: &data)
        pos += segSize
        writeSegment(name: "__DATA_CONST", vmaddr: Self.dataConstVA, vmsize: 0x4000, fileoff: Self.dataConstFileOff, filesize: 0x4000, maxprot: 3, initprot: 3, nsects: 0, at: pos, in: &data)
        pos += segSize
        writeSegment(name: "__TEXT_EXEC", vmaddr: Self.textExecVA, vmsize: Self.textExecSize, fileoff: Self.textExecFileOff, filesize: Self.textExecSize, maxprot: 5, initprot: 5, nsects: 1, at: pos, in: &data)
        pos += segSize
        writeSection(sectname: "__text", segname: "__TEXT_EXEC", addr: Self.textExecVA, size: Self.textExecSize, offset: UInt32(Self.textExecFileOff), at: pos, in: &data)

        // Layout inside __DATA_CONST (file offset 0x4000):
        //   0x4100: sysfilt_ops[17] table (index 16 -> 0x4200)
        //   0x4200: EVFILT_WORKLOOP filterops (f_flags = 0x10000)
        let sysfiltOpsOff = Self.dataConstFileOff + 0x100
        let wlOpsOff = Self.dataConstFileOff + 0x200
        writeUInt64(Self.dataConstVA + 0x200, at: Int(sysfiltOpsOff + 16 * 8), in: &data)
        writeUInt32(0x0001_0000, at: Int(wlOpsOff), in: &data)

        // Layout inside __TEXT_EXEC (file offset 0x8000):
        //   +0x100: kevent_register snippet pointing to sysfilt_ops (0x4100)
        //   +0x300: filt_wl_validate
        //   +0x400: filt_wltouch
        //   +0x500: filt_wlupdate
        //   +0x600: filt_wlattach
        //   +0x800..+0x4000: zero cave (3584 words > 1792 + 28 + 1024 = 2844)
        let keventRegOff = Self.textExecFileOff + 0x100
        let validateOff = Self.textExecFileOff + 0x300
        let touchOff = Self.textExecFileOff + 0x400
        let wlupdateOff = Self.textExecFileOff + 0x500
        let attachOff = Self.textExecFileOff + 0x600

        let dummyFnVA = Self.textExecVA + 0x200
        writeUInt32(0xD65F_03C0, at: Int(Self.textExecFileOff + 0x200), in: &data)
        writeUInt64(Self.textExecVA + 0x600, at: Int(wlOpsOff + 8), in: &data)   // f_attach
        writeUInt64(dummyFnVA, at: Int(wlOpsOff + 16), in: &data)                // f_detach
        writeUInt64(dummyFnVA, at: Int(wlOpsOff + 24), in: &data)                // f_event
        writeUInt64(Self.textExecVA + 0x400, at: Int(wlOpsOff + 32), in: &data)  // f_touch
        writeUInt64(dummyFnVA, at: Int(wlOpsOff + 40), in: &data)                // f_allow_drop
        writeUInt64(dummyFnVA, at: Int(wlOpsOff + 48), in: &data)                // f_process
        writeUInt64(dummyFnVA, at: Int(wlOpsOff + 56), in: &data)                // f_post_register_wait
        writeUInt64(0, at: Int(wlOpsOff + 64), in: &data)                        // f_peek

        // kevent_register anchor
        let adrpOff = keventRegOff + 20
        let sysfiltVA = Self.dataConstVA + 0x100
        writeUInt32(0x7940_1028, at: Int(keventRegOff + 0), in: &data) // ldrh w8, [x1, #8]
        writeUInt32(0x529F_FDC9, at: Int(keventRegOff + 4), in: &data) // mov w9, #0xffee
        writeUInt32(0x6B09_011F, at: Int(keventRegOff + 8), in: &data) // cmp w8, w9
        writeUInt32(0x5400_0403, at: Int(keventRegOff + 12), in: &data) // b.lo +0x80
        writeUInt32(0xD240_3D08, at: Int(keventRegOff + 16), in: &data) // eor x8, x8, #0xffff
        writeUInt32(encodeADRP(rd: 28, fromVA: Self.textExecVA + (adrpOff - Self.textExecFileOff), toVA: sysfiltVA), at: Int(adrpOff), in: &data)
        writeUInt32(0x9100_039C | (UInt32(sysfiltVA & 0xFFF) << 10), at: Int(adrpOff + 4), in: &data) // add x28, x28, #imm
        writeUInt32(0x8B08_0F88, at: Int(adrpOff + 8), in: &data) // add x8, x28, x8, lsl #3
        writeUInt32(0xF940_0108, at: Int(adrpOff + 12), in: &data) // ldr x8, [x8]

        // filt_wl_validate (+0x300)
        writeUInt32(0xAA00_03E8, at: Int(validateOff + 0), in: &data)   // mov x8, x0
        writeUInt32(0xB940_182A, at: Int(validateOff + 4), in: &data)   // ldr w10, [x1, #0x18]
        writeUInt32(0x3638_006A, at: Int(validateOff + 8), in: &data)   // tbz w10, #7, +0xc
        writeUInt32(0x7940_1429, at: Int(validateOff + 12), in: &data)  // ldrh w9, [x1, #0xa]
        writeUInt32(0x3708_0089, at: Int(validateOff + 16), in: &data)  // tbnz w9, #1, +0x10
        writeUInt32(0x5280_02C0, at: Int(validateOff + 20), in: &data)  // mov w0, #0x16 (EINVAL)
        writeUInt32(0x52B0_0008, at: Int(validateOff + 24), in: &data)  // mov w8, #-0x80000000
        writeUInt32(0x5280_0440, at: Int(validateOff + 28), in: &data)  // mov w0, #0x22 (ERANGE)
        writeUInt32(0xD65F_03C0, at: Int(validateOff + 32), in: &data)  // ret

        // filt_wltouch (+0x400)
        writeUInt32(encodeBL(from: touchOff + 0, to: validateOff), at: Int(touchOff + 0), in: &data)
        writeUInt32(0xAA13_03E2, at: Int(touchOff + 4), in: &data)      // mov x2, x19
        writeUInt32(0x5280_0024, at: Int(touchOff + 8), in: &data)      // mov w4, #1
        writeUInt32(encodeBL(from: touchOff + 12, to: wlupdateOff), at: Int(touchOff + 12), in: &data)
        writeUInt32(0xAA14_03E0, at: Int(touchOff + 16), in: &data)     // mov x0, x20 (epilogue)
        writeUInt32(0xD65F_0FFF, at: Int(touchOff + 16 + 24), in: &data) // retab

        // filt_wlupdate (+0x500)
        writeUInt32(0xD503_237F, at: Int(wlupdateOff + 0), in: &data)    // pacibsp
        writeUInt32(0x1217_6908, at: Int(wlupdateOff + 0x20), in: &data) // and w8, w8, #0xfffffe0f
        writeUInt32(0xD65F_0FFF, at: Int(wlupdateOff + 0x24), in: &data) // retab

        // filt_wlattach (+0x600)
        let einvalOff = attachOff + 0x80
        writeUInt32(0x7100_06DF, at: Int(attachOff + 0x00), in: &data) // cmp w22, #1
        writeUInt32(encodeBNe(from: attachOff + 0x04, to: einvalOff), at: Int(attachOff + 0x04), in: &data)
        writeUInt32(0xF940_1E69, at: Int(attachOff + 0x08), in: &data) // ldr x9, [x19, #0x38]
        writeUInt32(0xF940_750A, at: Int(attachOff + 0x0C), in: &data) // ldr x10, [x8, #0xe8]

        writeUInt32(0xEB0B_015F, at: Int(attachOff + 0x20), in: &data) // cmp x10, x11
        writeUInt32(encodeBEq(from: attachOff + 0x24, to: einvalOff), at: Int(attachOff + 0x24), in: &data)
        writeUInt32(encodeTBNZ(reg: 9, bit: 5, from: attachOff + 0x28, to: einvalOff), at: Int(attachOff + 0x28), in: &data)
        writeUInt32(0x7940_8669, at: Int(attachOff + 0x2C), in: &data) // ldrh w9, [x19, #0x42]

        writeUInt32(0x5280_120A, at: Int(attachOff + 0x40), in: &data) // mov w10, #0x90
        writeUInt32(0x5280_02C0, at: Int(attachOff + 0x44), in: &data) // mov w0, #0x16
        writeUInt32(0x6A0A_013F, at: Int(attachOff + 0x48), in: &data) // tst w9, w10

        writeUInt32(0x5280_0015, at: Int(einvalOff), in: &data)        // mov w21, #0
        writeUInt32(0xD65F_0FFF, at: Int(einvalOff + 4), in: &data)

        // End of code marker before cave so zero run starts cleanly at +0x800.
        writeUInt32(0xD503_201F, at: Int(Self.textExecFileOff + 0x7FC), in: &data)
        return data
    }

    private func writeSegment(
        name: String,
        vmaddr: UInt64,
        vmsize: UInt64,
        fileoff: UInt64,
        filesize: UInt64,
        maxprot: UInt32,
        initprot: UInt32,
        nsects: UInt32,
        at offset: Int,
        in data: inout Data
    ) {
        writeUInt32(0x19, at: offset, in: &data) // LC_SEGMENT_64
        writeUInt32(UInt32(72 + Int(nsects) * 80), at: offset + 4, in: &data)
        writeFixedString(name, length: 16, at: offset + 8, in: &data)
        writeUInt64(vmaddr, at: offset + 24, in: &data)
        writeUInt64(vmsize, at: offset + 32, in: &data)
        writeUInt64(fileoff, at: offset + 40, in: &data)
        writeUInt64(filesize, at: offset + 48, in: &data)
        writeUInt32(maxprot, at: offset + 56, in: &data)
        writeUInt32(initprot, at: offset + 60, in: &data)
        writeUInt32(nsects, at: offset + 64, in: &data)
    }

    private func writeSection(
        sectname: String,
        segname: String,
        addr: UInt64,
        size: UInt64,
        offset fileOff: UInt32,
        at pos: Int,
        in data: inout Data
    ) {
        writeFixedString(sectname, length: 16, at: pos, in: &data)
        writeFixedString(segname, length: 16, at: pos + 16, in: &data)
        writeUInt64(addr, at: pos + 32, in: &data)
        writeUInt64(size, at: pos + 40, in: &data)
        writeUInt32(fileOff, at: pos + 48, in: &data)
    }

    private func writeFixedString(_ s: String, length: Int, at off: Int, in data: inout Data) {
        let bytes = Array(s.utf8.prefix(length))
        data.replaceSubrange(off..<(off + bytes.count), with: bytes)
    }

    private func writeUInt32(_ v: UInt32, at off: Int, in data: inout Data) {
        var le = v.littleEndian
        withUnsafeBytes(of: &le) { data.replaceSubrange(off..<(off + 4), with: $0) }
    }

    private func writeUInt64(_ v: UInt64, at off: Int, in data: inout Data) {
        var le = v.littleEndian
        withUnsafeBytes(of: &le) { data.replaceSubrange(off..<(off + 8), with: $0) }
    }

    private func encodeADRP(rd: UInt32, fromVA: UInt64, toVA: UInt64) -> UInt32 {
        let pageDelta = (Int64(bitPattern: toVA & ~0xFFF) - Int64(bitPattern: fromVA & ~0xFFF)) / 0x1000
        let imm = UInt32(truncatingIfNeeded: pageDelta) & 0x1F_FFFF
        return 0x9000_0000 | ((imm & 0x3) << 29) | (((imm >> 2) & 0x7_FFFF) << 5) | rd
    }

    private func encodeBL(from: UInt64, to: UInt64) -> UInt32 {
        let words = (Int64(bitPattern: to) - Int64(bitPattern: from)) / 4
        return 0x9400_0000 | (UInt32(truncatingIfNeeded: words) & 0x03FF_FFFF)
    }

    private func encodeBEq(from: UInt64, to: UInt64) -> UInt32 {
        let words = (Int64(bitPattern: to) - Int64(bitPattern: from)) / 4
        return 0x5400_0000 | ((UInt32(truncatingIfNeeded: words) & 0x7_FFFF) << 5)
    }

    private func encodeBNe(from: UInt64, to: UInt64) -> UInt32 {
        let words = (Int64(bitPattern: to) - Int64(bitPattern: from)) / 4
        return 0x5400_0001 | ((UInt32(truncatingIfNeeded: words) & 0x7_FFFF) << 5)
    }

    private func encodeTBNZ(reg: UInt32, bit: UInt32, from: UInt64, to: UInt64) -> UInt32 {
        let words = (Int64(bitPattern: to) - Int64(bitPattern: from)) / 4
        return 0x3700_0000 | (bit << 19) | ((UInt32(truncatingIfNeeded: words) & 0x3FFF) << 5) | reg
    }
}

private extension UInt32 {
    var littleEndianBytes: [UInt8] {
        let v = self.littleEndian
        return [
            UInt8(truncatingIfNeeded: v),
            UInt8(truncatingIfNeeded: v >> 8),
            UInt8(truncatingIfNeeded: v >> 16),
            UInt8(truncatingIfNeeded: v >> 24),
        ]
    }
}
