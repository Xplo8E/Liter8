import Foundation
import XCTest
@testable import Liter8Core

final class KernelHybridVMFlagsResolverTests: XCTestCase {
    private static let real22H390KernelPath =
        "/Users/tretrauit/Documents/code/firmware-research/22H390/22H390__iPhone11,6/kernelcache.release.iPhone11,2_4_6"
    private static let real24B156KernelPath =
        "/Users/tretrauit/Documents/code/firmware-research/24B156/cryptex-sys/extracted/kc24.bin"
    private static let activeHybridRecordsPath =
        "/Users/tretrauit/Documents/code/firmware-research/work-d331pap-hybrid27/patch-records/boot-kernel.json"

    func testResolvesAppliesAndReResolvesIdempotentlyOnSyntheticKernel() throws {
        let image = SyntheticVMFlagsKernel().buildImage()
        let resolver = KernelHybridVMFlagsResolver()

        let records = try resolver.resolve(in: image)
        XCTAssertEqual(records.count, 5)
        XCTAssertEqual(Set(records.map(\.offset)).count, 5)
        XCTAssertEqual(Set(records.map(\.id)).count, 5)
        XCTAssertTrue(records.allSatisfy { $0.id.hasPrefix("kernel.hybrid-vm-flags.") })
        XCTAssertTrue(records.allSatisfy { $0.originalBytes.count == 4 && $0.replacementBytes.count == 4 })

        let applied = try GuardedPatchApplier.apply(records, to: image)
        XCTAssertTrue(applied.dispositions.values.allSatisfy { $0 == .applied })

        let patched = BinaryImage(data: applied.data)
        let reresolved = try resolver.resolve(in: patched)
        XCTAssertEqual(reresolved, records)

        let reapplied = try GuardedPatchApplier.apply(reresolved, to: patched)
        XCTAssertEqual(reapplied.data, applied.data)
        XCTAssertTrue(reapplied.dispositions.values.allSatisfy { $0 == .alreadyApplied })
    }

    func testFailsClosedOnMissingAnchors() {
        var builder = SyntheticVMFlagsKernel()
        builder.omitAllSites = true
        XCTAssertThrowsError(try KernelHybridVMFlagsResolver().resolve(in: builder.buildImage())) { error in
            guard case PatchfinderError.missingAnchor = error else {
                return XCTFail("expected missingAnchor, got \(error)")
            }
        }
    }

    func testFailsClosedOnMixedCleanAndPatchedState() {
        var builder = SyntheticVMFlagsKernel()
        builder.patchOnlyKernelAllocate = true
        XCTAssertThrowsError(try KernelHybridVMFlagsResolver().resolve(in: builder.buildImage())) { error in
            guard case PatchfinderError.noCandidate(let msg) = error else {
                return XCTFail("expected noCandidate, got \(error)")
            }
            XCTAssertTrue(msg.contains("mixed VM_FLAGS mask state"), "unexpected message: \(msg)")
        }
    }

    func testFailsClosedOn24B156Mask() {
        var builder = SyntheticVMFlagsKernel()
        builder.allocateHi16 = 0x00BF
        XCTAssertThrowsError(try KernelHybridVMFlagsResolver().resolve(in: builder.buildImage())) { error in
            guard case PatchfinderError.noCandidate(let msg) = error else {
                return XCTFail("expected noCandidate, got \(error)")
            }
            XCTAssertTrue(msg.contains("0x00bf8f60"), "unexpected message: \(msg)")
        }
    }

    func testFailsClosedOnDisagreeingMapWrapperTargets() {
        var builder = SyntheticVMFlagsKernel()
        builder.divergeSecondMapTarget = true
        XCTAssertThrowsError(try KernelHybridVMFlagsResolver().resolve(in: builder.buildImage())) { error in
            guard case PatchfinderError.noCandidate(let msg) = error else {
                return XCTFail("expected noCandidate, got \(error)")
            }
            XCTAssertTrue(msg.contains("disagree on vm_map_enter callee"), "unexpected message: \(msg)")
        }
    }

    func testFailsClosedOnMissingSecondExternalAllocate() {
        var builder = SyntheticVMFlagsKernel()
        builder.omitSecondExternalAllocate = true
        XCTAssertThrowsError(try KernelHybridVMFlagsResolver().resolve(in: builder.buildImage())) { error in
            guard case PatchfinderError.ambiguousCandidate(let name, let offsets) = error else {
                return XCTFail("expected ambiguousCandidate, got \(error)")
            }
            XCTAssertEqual(name, "kernel-hybrid-vm-flags.allocate-external")
            XCTAssertEqual(offsets.count, 1)
        }
    }

    func testFailsClosedOnCorruptedPreImage() throws {
        let image = SyntheticVMFlagsKernel().buildImage()
        let records = try KernelHybridVMFlagsResolver().resolve(in: image)
        var corrupted = image.data
        let idx = Int(records[0].offset)
        corrupted[idx] ^= 0xFF
        XCTAssertThrowsError(try GuardedPatchApplier.apply(records, to: BinaryImage(data: corrupted)))
    }

    func testResolvesAll5ExactRecordsOnReal22H390Kernelcache() throws {
        guard FileManager.default.fileExists(atPath: Self.real22H390KernelPath) else {
            throw XCTSkip("Private 22H390 kernelcache not available")
        }
        let image = try BinaryImage(contentsOf: URL(fileURLWithPath: Self.real22H390KernelPath))
        let resolver = KernelHybridVMFlagsResolver()
        let records = try resolver.resolve(in: image)

        XCTAssertEqual(records.count, 5)
        XCTAssertEqual(Set(records.map(\.offset)).count, 5)

        // All 5 edits must stay strictly inside com.apple.kernel.__TEXT_EXEC,__text.
        let kernelTextRange: Range<UInt64> = 0x00E4_4000..<0x0162_9BCC
        let expected: [UInt64: (UInt32, UInt32)] = [
            0x00F4_A528: (0x72A0_1F08, 0x72A0_1708), // mach_vm_allocate_kernel:   movk w8, #0xf8 -> #0xb8
            0x00FA_20D8: (0x72A0_1F08, 0x72A0_1708), // mach_vm_allocate_external: movk w8, #0xf8 -> #0xb8
            0x00FA_213C: (0x72A0_1F08, 0x72A0_1708), // vm_allocate_external:      movk w8, #0xf8 -> #0xb8
            0x00FA_26C4: (0x72A0_0D09, 0x72A0_0509), // mach_vm_map_external:      movk w9, #0x68 -> #0x28
            0x00FA_2728: (0x72A0_0D09, 0x72A0_0509), // vm_map_external:           movk w9, #0x68 -> #0x28
        ]
        for record in records {
            XCTAssertTrue(
                kernelTextRange.contains(record.offset)
                    && kernelTextRange.contains(record.offset + UInt64(record.replacementBytes.count) - 1),
                "record \(record.id) at \(record.offset.hex) outside com.apple.kernel.__TEXT_EXEC,__text"
            )
            guard let (orig, repl) = expected[record.offset] else {
                XCTFail("unexpected record offset \(record.offset.hex) (\(record.id))")
                continue
            }
            XCTAssertEqual(record.originalBytes, Data(withUnsafeBytes(of: orig.littleEndian, Array.init)))
            XCTAssertEqual(record.replacementBytes, Data(withUnsafeBytes(of: repl.littleEndian, Array.init)))
        }

        // Verify zero overlap with non-VM-flags records in the active hybrid boot-kernel.json if present.
        if let jsonData = try? Data(contentsOf: URL(fileURLWithPath: Self.activeHybridRecordsPath)),
           let existing = try? JSONDecoder().decode([PatchRecord].self, from: jsonData) {
            XCTAssertGreaterThanOrEqual(existing.count, 964)
            let newRanges = records.map { $0.offset..<($0.offset + UInt64($0.replacementBytes.count)) }
            for old in existing where !old.id.hasPrefix("kernel.hybrid-vm-flags.") {
                let oldRange = old.offset..<(old.offset + UInt64(old.replacementBytes.count))
                for nr in newRanges {
                    XCTAssertFalse(nr.overlaps(oldRange), "overlap between \(nr) and \(old.id) \(oldRange)")
                }
            }
        }

        // Guarded apply + idempotent re-resolve/re-apply on real 22H390.
        let applied = try GuardedPatchApplier.apply(records, to: image)
        XCTAssertTrue(applied.dispositions.values.allSatisfy { $0 == .applied })
        let patched = BinaryImage(data: applied.data)
        XCTAssertEqual(try resolver.resolve(in: patched), records)
        let reapplied = try GuardedPatchApplier.apply(records, to: patched)
        XCTAssertEqual(reapplied.data, applied.data)
        XCTAssertTrue(reapplied.dispositions.values.allSatisfy { $0 == .alreadyApplied })
    }

    func testFailsClosedOnReal24B156Kernelcache() throws {
        guard FileManager.default.fileExists(atPath: Self.real24B156KernelPath) else {
            throw XCTSkip("Private 24B156 kernelcache not available")
        }
        let image = try BinaryImage(contentsOf: URL(fileURLWithPath: Self.real24B156KernelPath))
        XCTAssertThrowsError(try KernelHybridVMFlagsResolver().resolve(in: image))
    }

    func testNonHybridBootWithSEPRemains274Records() throws {
        guard FileManager.default.fileExists(atPath: Self.real22H390KernelPath) else {
            throw XCTSkip("Private 22H390 kernelcache not available")
        }
        let image = try BinaryImage(contentsOf: URL(fileURLWithPath: Self.real22H390KernelPath))
        let records = try KernelBootWithSEPResolver().resolve(in: image)
        XCTAssertEqual(records.count, 274)
    }
}

private struct SyntheticVMFlagsKernel {
    var omitAllSites = false
    var patchOnlyKernelAllocate = false
    var allocateHi16: UInt16 = 0x00F8
    var mapHi16: UInt16 = 0x0068
    var divergeSecondMapTarget = false
    var omitSecondExternalAllocate = false

    private static let textVMBase: UInt64 = 0xFFFF_FFF0_0700_4000
    private static let execFileOffset: UInt64 = 0x1000
    private static let execSize: UInt64 = 0x2000
    private static let totalSize = 0x3000

    func buildImage() -> BinaryImage {
        var data = Data(count: Self.totalSize)

        // Thin Mach-O 64 header with 2 segments: __TEXT, __TEXT_EXEC.
        writeU32(0xFEED_FACF, to: &data, at: 0)
        writeU32(0x0100_000C, to: &data, at: 4)
        writeU32(2, to: &data, at: 16)
        writeU32(2 * 72, to: &data, at: 20)

        writeSegment(
            name: "__TEXT",
            vmaddr: Self.textVMBase,
            vmsize: 0x1000,
            fileoff: 0,
            filesize: 0x1000,
            initprot: 1,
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
            to: &data,
            at: 32 + 72
        )

        guard !omitAllSites else {
            return BinaryImage(data: data)
        }

        // Helper stubs at 0x2000 and 0x2040.
        let vmMapEnterA: UInt64 = 0x2000
        let vmMapEnterB: UInt64 = 0x2040
        writeU32(0xD65F_03C0, to: &data, at: vmMapEnterA)
        writeU32(0xD65F_03C0, to: &data, at: vmMapEnterB)

        // 1. mach_vm_allocate_kernel at 0x1100.
        let kallocEntry: UInt64 = 0x1100
        let kallocHi: UInt16 = patchOnlyKernelAllocate ? 0x00B8 : allocateHi16
        var pc = kallocEntry
        writeU32(ARM64.pacibsp, to: &data, at: pc); pc += 4
        writeU32(0xD101_C3FF, to: &data, at: pc); pc += 4 // sub sp, sp, #0x70
        writeU32(0xA905_4FF4, to: &data, at: pc); pc += 4 // stp x20, x19, [sp, #0x50]
        writeU32(0xA906_7BFD, to: &data, at: pc); pc += 4 // stp x29, x30, [sp, #0x60]
        writeU32(0x9101_83FD, to: &data, at: pc); pc += 4 // add x29, sp, #0x60
        writeU32(0xB400_00E0, to: &data, at: pc); pc += 4 // cbz x0, .+0x1c
        writeU32(encodeMovzW(rd: 8, imm16: 0x8F60), to: &data, at: pc); pc += 4
        writeU32(encodeMovkW16(rd: 8, imm16: kallocHi), to: &data, at: pc); pc += 4
        writeU32(0xEA08_007F, to: &data, at: pc); pc += 4 // tst x3, x8
        writeU32(encodeBEQ(from: pc, to: pc + 12), to: &data, at: pc); pc += 4
        writeU32(0x5280_0093, to: &data, at: pc); pc += 4 // mov w19, #4
        writeU32(ARM64.encodeDirectBranch(link: false, instructionOffset: pc, target: pc + 16)!, to: &data, at: pc); pc += 4
        writeU32(0xD503_201F, to: &data, at: pc); pc += 4 // nop

        // 2. Two external allocate wrappers at 0x1300 and 0x1400.
        let extAllocOffsets: [UInt64] = omitSecondExternalAllocate ? [0x1300] : [0x1300, 0x1400]
        for base in extAllocOffsets {
            pc = base
            writeU32(encodeMovzW(rd: 8, imm16: 0x8F60), to: &data, at: pc); pc += 4
            writeU32(encodeMovkW16(rd: 8, imm16: allocateHi16), to: &data, at: pc); pc += 4
            writeU32(0x6A08_007F, to: &data, at: pc); pc += 4 // tst w3, w8
            writeU32(encodeBEQ(from: pc, to: pc + 12), to: &data, at: pc); pc += 4
            writeU32(0x5280_0080, to: &data, at: pc); pc += 4 // mov w0, #4
            writeU32(0xD65F_03C0, to: &data, at: pc); pc += 4 // ret
            writeU32(0x5200_0063, to: &data, at: pc); pc += 4 // eor w3, w3, #1
            writeU32(0xD280_0004, to: &data, at: pc); pc += 4 // mov x4, #0
            writeU32(ARM64.encodeDirectBranch(link: false, instructionOffset: pc, target: kallocEntry)!, to: &data, at: pc)
        }

        // 3. Two external map wrappers at 0x1500 and 0x1600.
        let mapSpecs: [(UInt64, UInt64)] = [
            (0x1500, vmMapEnterA),
            (0x1600, divergeSecondMapTarget ? vmMapEnterB : vmMapEnterA),
        ]
        for (base, callee) in mapSpecs {
            pc = base
            writeU32(encodeMovzW(rd: 9, imm16: 0x8F60), to: &data, at: pc); pc += 4
            writeU32(encodeMovkW16(rd: 9, imm16: mapHi16), to: &data, at: pc); pc += 4
            writeU32(0x6A09_009F, to: &data, at: pc); pc += 4 // tst w4, w9
            writeU32(encodeBEQ(from: pc, to: pc + 12), to: &data, at: pc); pc += 4
            writeU32(0x5280_0080, to: &data, at: pc); pc += 4 // mov w0, #4
            writeU32(0xD65F_03C0, to: &data, at: pc); pc += 4 // ret
            writeU32(ARM64.pacibsp, to: &data, at: pc); pc += 4
            writeU32(0xD100_C3FF, to: &data, at: pc); pc += 4 // sub sp, sp, #0x30
            writeU32(0x5200_0084, to: &data, at: pc); pc += 4 // eor w4, w4, #1
            writeU32(ARM64.encodeDirectBranch(link: true, instructionOffset: pc, target: callee)!, to: &data, at: pc); pc += 4
            writeU32(0xD65F_0FFF, to: &data, at: pc) // retab
        }

        return BinaryImage(data: data)
    }

    private func encodeMovzW(rd: UInt32, imm16: UInt16) -> UInt32 {
        0x5280_0000 | (UInt32(imm16) << 5) | (rd & 0x1F)
    }

    private func encodeMovkW16(rd: UInt32, imm16: UInt16) -> UInt32 {
        0x72A0_0000 | (UInt32(imm16) << 5) | (rd & 0x1F)
    }

    private func encodeBEQ(from: UInt64, to: UInt64) -> UInt32 {
        let words = (Int64(bitPattern: to) - Int64(bitPattern: from)) / 4
        return 0x5400_0000 | ((UInt32(truncatingIfNeeded: words) & 0x7_FFFF) << 5)
    }

    private func writeSegment(
        name: String,
        vmaddr: UInt64,
        vmsize: UInt64,
        fileoff: UInt64,
        filesize: UInt64,
        initprot: UInt32,
        to data: inout Data,
        at offset: Int
    ) {
        writeU32(0x19, to: &data, at: UInt64(offset))
        writeU32(72, to: &data, at: UInt64(offset + 4))
        let nameBytes = Array(name.utf8.prefix(16))
        data.replaceSubrange((offset + 8)..<(offset + 8 + nameBytes.count), with: nameBytes)
        writeU64(vmaddr, to: &data, at: UInt64(offset + 24))
        writeU64(vmsize, to: &data, at: UInt64(offset + 32))
        writeU64(fileoff, to: &data, at: UInt64(offset + 40))
        writeU64(filesize, to: &data, at: UInt64(offset + 48))
        writeU32(initprot, to: &data, at: UInt64(offset + 56))
        writeU32(initprot, to: &data, at: UInt64(offset + 60))
    }

    private func writeU32(_ value: UInt32, to data: inout Data, at offset: UInt64) {
        let i = Int(offset)
        data.replaceSubrange(i..<(i + 4), with: withUnsafeBytes(of: value.littleEndian, Array.init))
    }

    private func writeU64(_ value: UInt64, to data: inout Data, at offset: UInt64) {
        let i = Int(offset)
        data.replaceSubrange(i..<(i + 8), with: withUnsafeBytes(of: value.littleEndian, Array.init))
    }
}
