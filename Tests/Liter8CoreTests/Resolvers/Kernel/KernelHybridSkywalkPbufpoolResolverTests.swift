import Foundation
import XCTest
@testable import Liter8Core

final class KernelHybridSkywalkPbufpoolResolverTests: XCTestCase {
    private static let real22H390KernelPath =
        "/Users/tretrauit/Documents/code/firmware-research/22H390/22H390__iPhone11,6/kernelcache.release.iPhone11,2_4_6"
    private static let real24B156KernelPath =
        "/Users/tretrauit/Documents/code/firmware-research/24B156/cryptex-sys/extracted/kc24.bin"

    func testResolvesAppliesAndReResolvesIdempotentlyOnSyntheticKernel() throws {
        let image = SyntheticSkywalkPbufpoolKernel().buildImage()
        let resolver = KernelHybridSkywalkPbufpoolResolver()

        let records = try resolver.resolve(in: image)
        XCTAssertEqual(records.count, 1)
        let record = records[0]
        XCTAssertEqual(record.id, "kernel.hybrid-skywalk-pbufpool.md-type-default")
        XCTAssertEqual(record.component, "kernelcache")
        XCTAssertEqual(record.originalBytes, u32Bytes(0x1A88_1513)) // cinc w19, w8, eq
        XCTAssertEqual(record.replacementBytes, u32Bytes(0x5280_0053)) // mov w19, #2

        let applied = try GuardedPatchApplier.apply(records, to: image)
        XCTAssertEqual(applied.dispositions[record.id], .applied)

        let patched = BinaryImage(data: applied.data)
        let reresolved = try resolver.resolve(in: patched)
        XCTAssertEqual(reresolved, records)

        let reapplied = try GuardedPatchApplier.apply(reresolved, to: patched)
        XCTAssertEqual(reapplied.data, applied.data)
        XCTAssertEqual(reapplied.dispositions[record.id], .alreadyApplied)
    }

    func testFailsClosedOnMissingAnchorString() {
        var builder = SyntheticSkywalkPbufpoolKernel()
        builder.omitAnchorString = true
        XCTAssertThrowsError(try KernelHybridSkywalkPbufpoolResolver().resolve(in: builder.buildImage())) { error in
            guard case PatchfinderError.missingAnchor = error else {
                return XCTFail("expected missingAnchor, got \(error)")
            }
        }
    }

    func testFailsClosedOn24B156StyleUnconditionalMetadataType() {
        var builder = SyntheticSkywalkPbufpoolKernel()
        builder.use24B156Style = true
        XCTAssertThrowsError(try KernelHybridSkywalkPbufpoolResolver().resolve(in: builder.buildImage())) { error in
            guard case PatchfinderError.noCandidate(let msg) = error else {
                return XCTFail("expected noCandidate, got \(error)")
            }
            XCTAssertTrue(msg.contains("kbi_flags"), "unexpected message: \(msg)")
        }
    }

    func testFailsClosedOnAmbiguousSequence() {
        var builder = SyntheticSkywalkPbufpoolKernel()
        builder.duplicateCincSequence = true
        XCTAssertThrowsError(try KernelHybridPbufpoolResolveHelper.resolve(in: builder.buildImage())) { error in
            guard case PatchfinderError.ambiguousCandidate(let name, let offsets) = error else {
                return XCTFail("expected ambiguousCandidate, got \(error)")
            }
            XCTAssertEqual(name, "kernel-hybrid-skywalk-pbufpool.md-type-default")
            XCTAssertEqual(offsets.count, 2)
        }
    }

    func testFailsClosedWhenRegionParamsInitShapeInvalid() {
        var builder = SyntheticSkywalkPbufpoolKernel()
        builder.corruptRegionParamsInit = true
        XCTAssertThrowsError(try KernelHybridSkywalkPbufpoolResolver().resolve(in: builder.buildImage())) { error in
            guard case PatchfinderError.noCandidate(let msg) = error else {
                return XCTFail("expected noCandidate, got \(error)")
            }
            XCTAssertTrue(msg.contains("pp_region_params_init"), "unexpected message: \(msg)")
        }
    }

    func testFailsClosedWhenSiteOutsideKernelTextSection() {
        var builder = SyntheticSkywalkPbufpoolKernel()
        builder.includeFilesetOutsideText = true
        XCTAssertThrowsError(try KernelHybridSkywalkPbufpoolResolver().resolve(in: builder.buildImage())) { error in
            guard case PatchfinderError.noCandidate(let msg) = error else {
                return XCTFail("expected noCandidate, got \(error)")
            }
            XCTAssertTrue(msg.contains("com.apple.kernel.__TEXT_EXEC,__text"), "unexpected message: \(msg)")
        }
    }

    func testResolvesExactRecordAndRemainsDisjointOnReal22H390Kernelcache() throws {
        guard FileManager.default.fileExists(atPath: Self.real22H390KernelPath) else {
            throw XCTSkip("Private 22H390 kernelcache not available")
        }
        let image = try BinaryImage(contentsOf: URL(fileURLWithPath: Self.real22H390KernelPath))
        let resolver = KernelHybridSkywalkPbufpoolResolver()
        let records = try resolver.resolve(in: image)

        XCTAssertEqual(records.count, 1)
        let record = records[0]
        XCTAssertEqual(record.id, "kernel.hybrid-skywalk-pbufpool.md-type-default")
        XCTAssertEqual(record.offset, 0x0145_93F4)
        XCTAssertEqual(record.originalBytes, u32Bytes(0x1A88_1513)) // cinc w19, w8, eq
        XCTAssertEqual(record.replacementBytes, u32Bytes(0x5280_0053)) // mov w19, #2

        // Confirm wired into boot-hybrid-sep and disjoint from all sibling records.
        let existing = try KernelBootHybridSEPResolver().resolve(in: image)
        XCTAssertTrue(existing.contains(record))
        let targetRange = record.offset..<(record.offset + UInt64(record.originalBytes.count))
        for other in existing where other.id != record.id {
            let otherRange = other.offset..<(other.offset + UInt64(other.originalBytes.count))
            XCTAssertFalse(targetRange.overlaps(otherRange), "overlap with \(other.id) at \(other.offset.hex)")
        }

        // Confirm non-hybrid boot-sep count includes kernel-codesign-invalid (274 + 4).
        let nonHybrid = try KernelBootWithSEPResolver().resolve(in: image)
        XCTAssertEqual(nonHybrid.count, 278)

        // Guarded apply + idempotent re-resolve/re-apply with full boot-hybrid-sep plan.
        let applied = try GuardedPatchApplier.apply(existing, to: image)
        let patched = BinaryImage(data: applied.data)
        XCTAssertEqual(try resolver.resolve(in: patched), records)
        let reapplied = try GuardedPatchApplier.apply(records, to: patched)
        XCTAssertEqual(reapplied.data, applied.data)
        XCTAssertEqual(reapplied.dispositions[record.id], .alreadyApplied)
    }

    func testFailsClosedOnReal24B156Kernelcache() throws {
        guard FileManager.default.fileExists(atPath: Self.real24B156KernelPath) else {
            throw XCTSkip("Private 24B156 kernelcache not available")
        }
        let image = try BinaryImage(contentsOf: URL(fileURLWithPath: Self.real24B156KernelPath))
        XCTAssertThrowsError(try KernelHybridSkywalkPbufpoolResolver().resolve(in: image))
    }

    private func u32Bytes(_ value: UInt32) -> Data {
        Data(withUnsafeBytes(of: value.littleEndian, Array.init))
    }
}

private enum KernelHybridPbufpoolResolveHelper {
    static func resolve(in image: BinaryImage) throws -> [PatchRecord] {
        try KernelHybridSkywalkPbufpoolResolver().resolve(in: image)
    }
}

private struct SyntheticSkywalkPbufpoolKernel {
    var omitAnchorString = false
    var use24B156Style = false
    var duplicateCincSequence = false
    var corruptRegionParamsInit = false
    var includeFilesetOutsideText = false

    private static let textVMBase: UInt64 = 0xFFFF_FFF0_0700_4000
    private static let execFileOffset: UInt64 = 0x1000
    private static let execSize: UInt64 = 0x1000
    private static let totalSize = 0x3000

    func buildImage() -> BinaryImage {
        var data = Data(count: Self.totalSize)

        let ncmds: UInt32 = includeFilesetOutsideText ? 3 : 2
        let filesetCmdSize: UInt32 = 48
        let sizeofcmds: UInt32 = 72 * 2 + (includeFilesetOutsideText ? filesetCmdSize : 0)

        writeU32(0xFEED_FACF, to: &data, at: 0)
        writeU32(0x0100_000C, to: &data, at: 4)
        writeU32(ncmds, to: &data, at: 16)
        writeU32(sizeofcmds, to: &data, at: 20)

        writeSegment(
            name: "__TEXT",
            vmaddr: Self.textVMBase,
            vmsize: 0x1000,
            fileoff: 0,
            filesize: 0x1000,
            initprot: 1,
            nsects: 0,
            to: &data,
            at: 32
        )
        writeSegment(
            name: "__TEXT_EXEC",
            vmaddr: Self.textVMBase + Self.execFileOffset,
            vmsize: Self.execSize,
            fileoff: Self.execFileOffset,
            filesize: Self.execSize,
            initprot: 5,
            nsects: 0,
            to: &data,
            at: 32 + 72
        )
        if includeFilesetOutsideText {
            // Embed a minimal com.apple.kernel Mach-O at 0x2000 whose __text range excludes 0x1100.
            let filesetOff: UInt64 = 32 + 144
            writeU32(0x8000_0035, to: &data, at: filesetOff)
            writeU32(filesetCmdSize, to: &data, at: filesetOff + 4)
            writeU64(Self.textVMBase + 0x2000, to: &data, at: filesetOff + 8)
            writeU64(0x2000, to: &data, at: filesetOff + 16)
            writeU32(28, to: &data, at: filesetOff + 24)
            let nameBytes = Array("com.apple.kernel\0".utf8)
            data.replaceSubrange(Int(filesetOff + 28)..<(Int(filesetOff + 28) + nameBytes.count), with: nameBytes)

            let kOff: UInt64 = 0x2000
            writeU32(0xFEED_FACF, to: &data, at: kOff)
            writeU32(0x0100_000C, to: &data, at: kOff + 4)
            writeU32(1, to: &data, at: kOff + 16)
            writeU32(72 + 80, to: &data, at: kOff + 20)
            writeSegment(
                name: "__TEXT_EXEC",
                vmaddr: Self.textVMBase + 0x1800,
                vmsize: 0x400,
                fileoff: 0x1800,
                filesize: 0x400,
                initprot: 5,
                nsects: 1,
                to: &data,
                at: kOff + 32
            )
            let sectOff = kOff + 32 + 72
            let sectName = Array("__text\0".utf8)
            data.replaceSubrange(Int(sectOff)..<(Int(sectOff) + sectName.count), with: sectName)
            writeU64(Self.textVMBase + 0x1800, to: &data, at: sectOff + 32)
            writeU64(0x400, to: &data, at: sectOff + 40)
            writeU32(0x1800, to: &data, at: sectOff + 48)
        }

        // Anchor string in __TEXT.
        let strFO: UInt64 = 0x0500
        if !omitAnchorString {
            let bytes = Array("(init->kbi_max_frags != 0) && (init->kbi_max_frags <= UINT16_MAX)\0".utf8)
            data.replaceSubrange(Int(strFO)..<(Int(strFO) + bytes.count), with: bytes)
        }
        let strVA = Self.textVMBase + strFO

        // pp_region_params_init stub at 0x1400.
        let helperFO: UInt64 = 0x1400
        let helperVA = Self.textVMBase + helperFO
        var hpc = helperFO
        writeU32(ARM64.pacibsp, to: &data, at: hpc); hpc += 4
        writeU32(0x7100_043F, to: &data, at: hpc); hpc += 4 // cmp w1, #1
        writeU32(0x5400_0080, to: &data, at: hpc); hpc += 4 // b.eq
        writeU32(0x7100_083F, to: &data, at: hpc); hpc += 4 // cmp w1, #2
        writeU32(0x5280_2008, to: &data, at: hpc); hpc += 4 // mov w8, #0x100
        if !corruptRegionParamsInit {
            writeU32(0x5280_1108, to: &data, at: hpc); hpc += 4 // mov w8, #0x88
        }
        writeU32(0xD65F_0FFF, to: &data, at: hpc)

        // kern_pbufpool_create at 0x1100.
        var pc: UInt64 = 0x1100
        writeU32(ARM64.pacibsp, to: &data, at: pc); pc += 4
        if !use24B156Style {
            writeU32(0xB940_4418, to: &data, at: pc); pc += 4 // ldr w24, [x0, #0x44]
            writeU32(0x7200_031F, to: &data, at: pc); pc += 4 // tst w24, #1
            writeU32(0x5280_0028, to: &data, at: pc); pc += 4 // mov w8, #1
            writeU32(0x1A88_1513, to: &data, at: pc); pc += 4 // cinc w19, w8, eq
            if duplicateCincSequence {
                writeU32(0xB940_4418, to: &data, at: pc); pc += 4
                writeU32(0x7200_031F, to: &data, at: pc); pc += 4
                writeU32(0x5280_0028, to: &data, at: pc); pc += 4
                writeU32(0x1A88_1513, to: &data, at: pc); pc += 4
            }
            writeU32(0xAA13_03E1, to: &data, at: pc); pc += 4 // mov x1, x19
            writeU32(0xAA13_03E2, to: &data, at: pc); pc += 4 // mov x2, x19
        } else {
            writeU32(0x5280_0041, to: &data, at: pc); pc += 4 // mov w1, #2
            writeU32(0x5280_0042, to: &data, at: pc); pc += 4 // mov w2, #2
        }
        writeU32(0x5280_0006, to: &data, at: pc); pc += 4 // mov w6, #0
        let bl = ARM64.encodeDirectBranch(
            link: true,
            instructionOffset: Self.textVMBase + pc,
            target: helperVA
        )!
        writeU32(bl, to: &data, at: pc); pc += 4
        writeADRPAdd(reg: 0, targetVA: strVA, at: pc, into: &data); pc += 8
        writeU32(0xD65F_0FFF, to: &data, at: pc)

        return BinaryImage(data: data)
    }

    private func writeADRPAdd(reg: UInt32, targetVA: UInt64, at fileOffset: UInt64, into data: inout Data) {
        let adrpVA = Self.textVMBase + fileOffset
        let adrp = ARM64.encodeADRP(register: reg, instructionOffset: adrpVA, target: targetVA)!
        let add = ARM64.encodeAddImmediate(
            destination: reg,
            source: reg,
            immediate: UInt32(targetVA & 0xFFF)
        )!
        writeU32(adrp, to: &data, at: fileOffset)
        writeU32(add, to: &data, at: fileOffset + 4)
    }

    private func writeSegment(
        name: String,
        vmaddr: UInt64,
        vmsize: UInt64,
        fileoff: UInt64,
        filesize: UInt64,
        initprot: UInt32,
        nsects: UInt32,
        to data: inout Data,
        at offset: UInt64
    ) {
        writeU32(0x19, to: &data, at: offset)
        writeU32(72 + nsects * 80, to: &data, at: offset + 4)
        var nameBytes = Array(name.utf8.prefix(16))
        while nameBytes.count < 16 { nameBytes.append(0) }
        data.replaceSubrange(Int(offset + 8)..<Int(offset + 24), with: nameBytes)
        writeU64(vmaddr, to: &data, at: offset + 24)
        writeU64(vmsize, to: &data, at: offset + 32)
        writeU64(fileoff, to: &data, at: offset + 40)
        writeU64(filesize, to: &data, at: offset + 48)
        writeU32(initprot, to: &data, at: offset + 56)
        writeU32(initprot, to: &data, at: offset + 60)
        writeU32(nsects, to: &data, at: offset + 64)
    }

    private func writeU32(_ value: UInt32, to data: inout Data, at offset: UInt64) {
        let bytes = withUnsafeBytes(of: value.littleEndian, Array.init)
        data.replaceSubrange(Int(offset)..<Int(offset + 4), with: bytes)
    }

    private func writeU64(_ value: UInt64, to data: inout Data, at offset: UInt64) {
        let bytes = withUnsafeBytes(of: value.littleEndian, Array.init)
        data.replaceSubrange(Int(offset)..<Int(offset + 8), with: bytes)
    }
}
