import Foundation
import XCTest
@testable import Liter8Core

final class KernelHybridSkywalkSchemaResolverTests: XCTestCase {
    private static let real22H390KernelPath =
        "/Users/tretrauit/Documents/code/firmware-research/22H390/22H390__iPhone11,6/kernelcache.release.iPhone11,2_4_6"
    private static let real24B156KernelPath =
        "/Users/tretrauit/Documents/code/firmware-research/24B156/cryptex-sys/extracted/kc24.bin"

    func testResolvesAppliesAndReResolvesIdempotentlyOnSyntheticKernel() throws {
        let builder = SyntheticSkywalkSchemaKernel()
        let image = builder.buildImage()
        let resolver = KernelHybridSkywalkSchemaResolver()

        let records = try resolver.resolve(in: image)
        XCTAssertEqual(records.count, 32)
        XCTAssertEqual(Set(records.map(\.offset)).count, 32)
        XCTAssertEqual(Set(records.map(\.id)).count, 32)
        XCTAssertTrue(records.allSatisfy { $0.id.hasPrefix("kernel.hybrid-skywalk-schema.") })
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

    func testFailsClosedOnMissingAnchor() {
        var builder = SyntheticSkywalkSchemaKernel()
        builder.omitVersionAnchor = true
        XCTAssertThrowsError(try KernelHybridSkywalkSchemaResolver().resolve(in: builder.buildImage())) { error in
            guard case PatchfinderError.noCandidate(let msg) = error else {
                return XCTFail("expected noCandidate, got \(error)")
            }
            XCTAssertTrue(msg.contains("ch_schema_init"), "unexpected message: \(msg)")
        }
    }

    func testFailsClosedOnMixedCleanAndPatchedState() {
        var builder = SyntheticSkywalkSchemaKernel()
        builder.mixMaxRingsPatched = true
        XCTAssertThrowsError(try KernelHybridSkywalkSchemaResolver().resolve(in: builder.buildImage())) { error in
            guard case PatchfinderError.noCandidate(let msg) = error else {
                return XCTFail("expected noCandidate, got \(error)")
            }
            XCTAssertTrue(msg.contains("mixed Skywalk channel schema state"), "unexpected message: \(msg)")
        }
    }

    func testFailsClosedOnExtraSizingSite() {
        var builder = SyntheticSkywalkSchemaKernel()
        builder.addDuplicateSizingSite = true
        XCTAssertThrowsError(try KernelHybridSkywalkSchemaResolver().resolve(in: builder.buildImage())) { error in
            guard case PatchfinderError.ambiguousCandidate(let name, _) = error else {
                return XCTFail("expected ambiguousCandidate, got \(error)")
            }
            XCTAssertEqual(name, "kernel-hybrid-skywalk-schema.schema-sizing")
        }
    }

    func testFailsClosedOnMissingSecondFiniSite() {
        var builder = SyntheticSkywalkSchemaKernel()
        builder.omitSecondFiniSite = true
        XCTAssertThrowsError(try KernelHybridSkywalkSchemaResolver().resolve(in: builder.buildImage())) { error in
            guard case PatchfinderError.noCandidate(let msg) = error else {
                return XCTFail("expected noCandidate, got \(error)")
            }
            XCTAssertTrue(msg.contains("ch_schema_fini"), "unexpected message: \(msg)")
        }
    }

    func testResolvesAll32ExactRecordsOnReal22H390Kernelcache() throws {
        guard FileManager.default.fileExists(atPath: Self.real22H390KernelPath) else {
            throw XCTSkip("Private 22H390 kernelcache not available")
        }
        let image = try BinaryImage(contentsOf: URL(fileURLWithPath: Self.real22H390KernelPath))
        let resolver = KernelHybridSkywalkSchemaResolver()
        let records = try resolver.resolve(in: image)

        XCTAssertEqual(records.count, 32)
        XCTAssertEqual(Set(records.map(\.offset)).count, 32)

        let expected: [UInt64: (UInt32, UInt32)] = [
            // ch_schema_init (21)
            0x0140_0200: (0x9105_829A, 0x9105_C29A),
            0x0140_0218: (0xB901_1A9B, 0xB901_2A9B),
            0x0140_0228: (0xB901_1E99, 0xB901_2E99),
            0x0140_022C: (0x9104_6288, 0x9104_A288),
            0x0140_0238: (0xB901_2288, 0xB901_3288),
            0x0140_0240: (0xB901_2A88, 0xB901_3A88),
            0x0140_0248: (0xB901_2688, 0xB901_3688),
            0x0140_024C: (0x5280_0248, 0x5280_0268),
            0x0140_0694: (0xF900_9D48, 0xF900_A548),
            0x0140_069C: (0xB901_4148, 0xB901_5148),
            0x0140_06A4: (0xB901_4548, 0xB901_5548),
            0x0140_06B8: (0xF900_A548, 0xF900_AD48),
            0x0140_06D0: (0x9105_A113, 0x9105_E113),
            0x0140_0848: (0xF900_A55F, 0xF900_AD5F),
            0x0140_084C: (0xB901_5148, 0xB901_6148),
            0x0140_0860: (0xF900_9948, 0xF900_A148),
            0x0140_086C: (0xF900_995F, 0xF900_A15F),
            0x0140_0870: (0xB901_2D48, 0xB901_3D48),
            0x0140_0888: (0xF900_AD48, 0xF900_B548),
            0x0140_08A0: (0xB941_2908, 0xB941_3908),
            0x0140_08B4: (0xD105_8129, 0xD105_C129),
            // ch_schema_fini #1 & #2 (6)
            0x013F_FBD0: (0x9105_8029, 0x9105_C029),
            0x013F_FBD4: (0x9104_602A, 0x9104_A02A),
            0x013F_FBDC: (0xB941_282A, 0xB941_382A),
            0x0140_0BA4: (0x9105_8029, 0x9105_C029),
            0x0140_0BA8: (0x9104_602A, 0x9104_A02A),
            0x0140_0BB8: (0xB941_2828, 0xB941_3828),
            // max_rings + nx_*_prov_mem_new sizing (5)
            0x0140_88AC: (0x529F_FD48, 0x529F_FD28),
            0x0140_88C0: (0x1105_8108, 0x1105_C108),
            0x0140_CC58: (0x1105_8108, 0x1105_C108),
            0x0143_F9E0: (0x1105_8108, 0x1105_C108),
            0x0144_2210: (0x1105_8108, 0x1105_C108),
        ]

        XCTAssertEqual(Set(records.map(\.offset)), Set(expected.keys))
        for record in records {
            let (expOrig, expRepl) = try XCTUnwrap(expected[record.offset])
            let origLE = record.originalBytes.withUnsafeBytes { $0.loadUnaligned(as: UInt32.self).littleEndian }
            let replLE = record.replacementBytes.withUnsafeBytes { $0.loadUnaligned(as: UInt32.self).littleEndian }
            XCTAssertEqual(origLE, expOrig, "orig mismatch at \(record.offset.hex)")
            XCTAssertEqual(replLE, expRepl, "repl mismatch at \(record.offset.hex)")
        }

        let applied = try GuardedPatchApplier.apply(records, to: image)
        XCTAssertTrue(applied.dispositions.values.allSatisfy { $0 == .applied })

        let patched = BinaryImage(data: applied.data)
        let reresolved = try resolver.resolve(in: patched)
        XCTAssertEqual(reresolved, records)

        let reapplied = try GuardedPatchApplier.apply(reresolved, to: patched)
        XCTAssertEqual(reapplied.data, applied.data)
        XCTAssertTrue(reapplied.dispositions.values.allSatisfy { $0 == .alreadyApplied })
    }

    func testFailsClosedOnReal24B156Kernelcache() throws {
        guard FileManager.default.fileExists(atPath: Self.real24B156KernelPath) else {
            throw XCTSkip("Private 24B156 kernelcache not available")
        }
        let image = try BinaryImage(contentsOf: URL(fileURLWithPath: Self.real24B156KernelPath))
        XCTAssertThrowsError(try KernelHybridSkywalkSchemaResolver().resolve(in: image))
    }
}

private struct SyntheticSkywalkSchemaKernel {
    var omitVersionAnchor = false
    var mixMaxRingsPatched = false
    var addDuplicateSizingSite = false
    var omitSecondFiniSite = false

    func buildImage() -> BinaryImage {
        var words: [UInt32] = []

        // Leading NOP so `ARM64.functionStart` finds `pacibsp` strictly after `range.lowerBound`.
        words.append(ARM64.nop)

        // Function 1: ch_schema_init
        words.append(ARM64.pacibsp)
        words.append(0x9105_829A) // add x26, x20, #0x160
        words.append(0xB901_1A9B) // str w27, [x20, #0x118]
        words.append(0xB901_1E99) // str w25, [x20, #0x11c]
        words.append(0x9104_6288) // add x8, x20, #0x118
        words.append(0xB901_2288) // str w8, [x20, #0x120]
        words.append(0xB901_2A88) // str w8, [x20, #0x128]
        words.append(0xB901_2688) // str w8, [x20, #0x124]
        words.append(omitVersionAnchor ? ARM64.nop : 0x5280_0248) // mov w8, #0x12
        words.append(0x9100_2280) // add x0, x20, #0x8
        words.append(0xB900_0288) // str w8, [x20]
        words.append(0x5280_2002) // mov w2, #0x100
        words.append(0x9400_0020) // bl +0x80 (strlcpy stub)
        words.append(0x9104_2288) // add x8, x20, #0x108
        words.append(0x3D80_0100) // str q0, [x8]
        words.append(0x9105_A113) // add x19, x8, #0x168
        words.append(0xF81F_8268) // stur x8, [x19, #-8]
        words.append(0xF900_9D48) // str x8, [x10, #0x138]
        words.append(0xB901_4148) // str w8, [x10, #0x140]
        words.append(0xB901_4548) // str w8, [x10, #0x144]
        words.append(0xF900_A548) // str x8, [x10, #0x148]
        words.append(0xF900_A55F) // str xzr, [x10, #0x148]
        words.append(0xB901_5148) // str w8, [x10, #0x150]
        words.append(0xF900_9948) // str x8, [x10, #0x130]
        words.append(0xF900_995F) // str xzr, [x10, #0x130]
        words.append(0xB901_2D48) // str w8, [x10, #0x12c]
        words.append(0xF900_AD48) // str x8, [x10, #0x158]
        words.append(0xB941_2908) // ldr w8, [x8, #0x128]
        words.append(0x4EB1_B800) // addv.4s s0, v0
        words.append(0x1E26_0009) // fmov w9, s0
        words.append(0xD105_8129) // sub x9, x9, #0x160
        words.append(ARM64.ret)

        // Function 2: ch_schema_fini #1
        words.append(ARM64.pacibsp)
        words.append(0x9105_8029) // add x9, x1, #0x160
        words.append(0x9104_602A) // add x10, x1, #0x118
        words.append(0x3DC0_0140) // ldr q0, [x10]
        words.append(0xB941_282A) // ldr w10, [x1, #0x128]
        words.append(0x4EB1_B800) // addv.4s s0, v0
        words.append(0x1E26_000B) // fmov w11, s0
        words.append(0x0B0A_016A) // add w10, w11, w10
        words.append(0x8B2A_5129) // add x9, x9, w10, uxtw #4
        words.append(ARM64.ret)

        // Function 3: ch_schema_fini #2
        words.append(ARM64.pacibsp)
        if !omitSecondFiniSite {
            words.append(0x9105_8029) // add x9, x1, #0x160
            words.append(0x9104_602A) // add x10, x1, #0x118
            words.append(0x3DC0_0140) // ldr q0, [x10]
            words.append(0xB941_2828) // ldr w8, [x1, #0x128]
            words.append(0x4EB1_B800) // addv.4s s0, v0
            words.append(0x1E26_000A) // fmov w10, s0
            words.append(0x0B08_0148) // add w8, w10, w8
            words.append(0x8B28_5128) // add x8, x9, w8, uxtw #4
        }
        words.append(ARM64.ret)

        // Function 4: sizing site #1 with max_rings guard
        words.append(ARM64.pacibsp)
        words.append(mixMaxRingsPatched ? 0x529F_FD28 : 0x529F_FD48) // mov w8, #0xffe9 / #0xffea
        words.append(0x72A1_FFE8) // movk w8, #0xfff, lsl #16
        words.append(0x531C_6D28) // lsl w8, w9, #4
        words.append(0x1105_8108) // add w8, w8, #0x160
        words.append(0x5280_0C08) // mov w8, #0x60
        words.append(ARM64.ret)

        // Sizing sites #2..#4 (+ optional duplicate #5)
        let extraSizing = addDuplicateSizingSite ? 4 : 3
        for _ in 0..<extraSizing {
            words.append(ARM64.pacibsp)
            words.append(0x531C_6EE8) // lsl w8, w23, #4
            words.append(0x1105_8108) // add w8, w8, #0x160
            words.append(0x5280_0C08) // mov w8, #0x60
            words.append(ARM64.ret)
        }

        // Trailing padding so bounds checks always have headroom.
        words.append(contentsOf: repeatElement(ARM64.nop, count: 16))

        let textFileOff: UInt64 = 0x1000
        let textSize = UInt64(words.count * 4)
        let vmBase: UInt64 = 0xFFFF_FFF0_0700_4000

        var data = Data(count: Int(textFileOff + textSize))
        func writeU32(_ val: UInt32, at off: Int) {
            var le = val.littleEndian
            withUnsafeBytes(of: &le) { data.replaceSubrange(off..<(off + 4), with: $0) }
        }
        func writeU64(_ val: UInt64, at off: Int) {
            var le = val.littleEndian
            withUnsafeBytes(of: &le) { data.replaceSubrange(off..<(off + 8), with: $0) }
        }

        writeU32(0xFEED_FACF, at: 0)
        writeU32(0x0100_000C, at: 4)
        writeU32(0, at: 8)
        writeU32(2, at: 12)
        writeU32(1, at: 16)
        writeU32(152, at: 20)

        let segOff = 32
        writeU32(0x19, at: segOff)
        writeU32(152, at: segOff + 4)
        data.replaceSubrange((segOff + 8)..<(segOff + 19), with: Data("__TEXT_EXEC".utf8))
        writeU64(vmBase + textFileOff, at: segOff + 24)
        writeU64((textSize + 0xFFF) & ~0xFFF, at: segOff + 32)
        writeU64(textFileOff, at: segOff + 40)
        writeU64(textSize, at: segOff + 48)
        writeU32(5, at: segOff + 56)
        writeU32(5, at: segOff + 60)
        writeU32(1, at: segOff + 64)

        let secOff = segOff + 72
        data.replaceSubrange(secOff..<(secOff + 6), with: Data("__text".utf8))
        data.replaceSubrange((secOff + 16)..<(secOff + 27), with: Data("__TEXT_EXEC".utf8))
        writeU64(vmBase + textFileOff, at: secOff + 32)
        writeU64(textSize, at: secOff + 40)
        writeU32(UInt32(textFileOff), at: secOff + 48)
        writeU32(2, at: secOff + 52)
        writeU32(0x8000_0400, at: secOff + 64)

        for (i, w) in words.enumerated() {
            writeU32(w, at: Int(textFileOff) + i * 4)
        }
        return BinaryImage(data: data)
    }
}
