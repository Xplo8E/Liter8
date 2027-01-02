import Foundation
import XCTest
@testable import Liter8Core

final class KernelHybridSkywalkMetadataResolverTests: XCTestCase {
    private static let real22H390KernelPath =
        "/Users/tretrauit/Documents/code/firmware-research/22H390/22H390__iPhone11,6/kernelcache.release.iPhone11,2_4_6"
    private static let real24B156KernelPath =
        "/Users/tretrauit/Documents/code/firmware-research/24B156/cryptex-sys/extracted/kc24.bin"

    func testResolvesAppliesAndReResolvesIdempotentlyOnSyntheticKernel() throws {
        let image = SyntheticSkywalkMetadataKernel().buildImage()
        let resolver = KernelHybridSkywalkMetadataResolver()

        let records = try resolver.resolve(in: image)
        XCTAssertEqual(records.count, 15)
        XCTAssertEqual(Set(records.map(\.offset)).count, 15)
        XCTAssertEqual(Set(records.map(\.id)).count, 15)
        XCTAssertTrue(records.allSatisfy { $0.id.hasPrefix("kernel.hybrid-skywalk-metadata.") })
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

    func testFailsClosedOnMissingSkMaxFlowsAnchor() {
        var builder = SyntheticSkywalkMetadataKernel()
        builder.omitSkMaxFlowsString = true
        XCTAssertThrowsError(try KernelHybridSkywalkMetadataResolver().resolve(in: builder.buildImage())) { error in
            guard case PatchfinderError.missingAnchor = error else {
                return XCTFail("expected missingAnchor, got \(error)")
            }
        }
    }

    func testFailsClosedWhenFswOverrideRemovedLike24B156() {
        var builder = SyntheticSkywalkMetadataKernel()
        builder.omitFswSubtypeOverride = true
        XCTAssertThrowsError(try KernelHybridSkywalkMetadataResolver().resolve(in: builder.buildImage())) { error in
            guard case PatchfinderError.noCandidate(let msg) = error else {
                return XCTFail("expected noCandidate, got \(error)")
            }
            XCTAssertTrue(msg.contains("nx_fsw_prov_params_adjust_cb"), "unexpected message: \(msg)")
        }
    }

    func testFailsClosedOnMixedCleanAndPatchedState() {
        var builder = SyntheticSkywalkMetadataKernel()
        builder.patchOnlyFsw = true
        XCTAssertThrowsError(try KernelHybridSkywalkMetadataResolver().resolve(in: builder.buildImage())) { error in
            guard case PatchfinderError.noCandidate(let msg) = error else {
                return XCTFail("expected noCandidate, got \(error)")
            }
            XCTAssertTrue(msg.contains("mixed Skywalk metadata state"), "unexpected message: \(msg)")
        }
    }

    func testFailsClosedOnMissingFifthNxdomCaller() {
        var builder = SyntheticSkywalkMetadataKernel()
        builder.omitMonitorCaller = true
        XCTAssertThrowsError(try KernelHybridSkywalkMetadataResolver().resolve(in: builder.buildImage())) { error in
            guard case PatchfinderError.ambiguousCandidate(let name, let offsets) = error else {
                return XCTFail("expected ambiguousCandidate, got \(error)")
            }
            XCTAssertEqual(name, "kernel-hybrid-skywalk-metadata.nxdom-attach-callers")
            XCTAssertEqual(offsets.count, 4)
        }
    }

    func testFailsClosedOnCorruptSrpEntryIndex() {
        var builder = SyntheticSkywalkMetadataKernel()
        builder.corruptSrpIndex = true
        XCTAssertThrowsError(try KernelHybridSkywalkMetadataResolver().resolve(in: builder.buildImage())) { error in
            guard case PatchfinderError.noCandidate(let msg) = error else {
                return XCTFail("expected noCandidate, got \(error)")
            }
            XCTAssertTrue(msg.contains("srp_array[18] index mismatch"), "unexpected message: \(msg)")
        }
    }

    func testResolvesAll15ExactRecordsOnReal22H390Kernelcache() throws {
        guard FileManager.default.fileExists(atPath: Self.real22H390KernelPath) else {
            throw XCTSkip("Private 22H390 kernelcache not available")
        }
        let image = try BinaryImage(contentsOf: URL(fileURLWithPath: Self.real22H390KernelPath))
        let resolver = KernelHybridSkywalkMetadataResolver()
        let records = try resolver.resolve(in: image)

        XCTAssertEqual(records.count, 15)
        XCTAssertEqual(Set(records.map(\.offset)).count, 15)

        let expected: [UInt64: (UInt32, UInt32)] = [
            // nx_fsw_prov_params_adjust_cb: mov w9, #1 -> mov w9, #2
            0x0140_CDBC: (0x5280_0029, 0x5280_0049),
            // nxdom upipe (0), kpipe (1), monitor (4): md_type/md_subtype 1 -> 2
            0x033B_E5DC: (1, 2),
            0x033B_E5E0: (1, 2),
            0x033B_EFF4: (1, 2),
            0x033B_EFF8: (1, 2),
            0x033B_CF9C: (1, 2),
            0x033B_CFA0: (1, 2),
            // srp_array[9] umd, [18] kmd, [19] rxkmd, [20] txkmd: md_type/md_subtype 1 -> 2
            0x00A2_7B68: (1, 2),
            0x00A2_7B6C: (1, 2),
            0x00A2_7DF0: (1, 2),
            0x00A2_7DF4: (1, 2),
            0x00A2_7E38: (1, 2),
            0x00A2_7E3C: (1, 2),
            0x00A2_7E80: (1, 2),
            0x00A2_7E84: (1, 2),
        ]
        XCTAssertEqual(records.count, expected.count)
        for record in records {
            guard let (orig, repl) = expected[record.offset] else {
                XCTFail("unexpected record offset \(record.offset.hex) (\(record.id))")
                continue
            }
            XCTAssertEqual(record.originalBytes, Data(withUnsafeBytes(of: orig.littleEndian, Array.init)))
            XCTAssertEqual(record.replacementBytes, Data(withUnsafeBytes(of: repl.littleEndian, Array.init)))
        }

        // Disjoint from Round 3 Skywalk schema resolver records.
        let schemaRecords = try KernelHybridSkywalkSchemaResolver().resolve(in: image)
        let metadataBytes = byteRanges(for: records)
        let schemaBytes = byteRanges(for: schemaRecords)
        for m in metadataBytes {
            for s in schemaBytes {
                XCTAssertFalse(m.overlaps(s), "overlap between \(m) and \(s)")
            }
        }

        // Full guarded apply + idempotent re-resolve/re-apply on combined Skywalk records.
        let combined = schemaRecords + records
        let applied = try GuardedPatchApplier.apply(combined, to: image)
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
        XCTAssertThrowsError(try KernelHybridSkywalkMetadataResolver().resolve(in: image))
    }

    private func byteRanges(for records: [PatchRecord]) -> [Range<UInt64>] {
        records.map { $0.offset..<($0.offset + UInt64($0.originalBytes.count)) }
    }
}

private struct SyntheticSkywalkMetadataKernel {
    var omitSkMaxFlowsString = false
    var omitFswSubtypeOverride = false
    var patchOnlyFsw = false
    var omitMonitorCaller = false
    var corruptSrpIndex = false

    private static let textVMBase: UInt64 = 0xFFFF_FFF0_0700_4000
    private static let execFileOffset: UInt64 = 0x1000
    private static let execSize: UInt64 = 0x2000
    private static let dataFileOffset: UInt64 = 0x3000
    private static let dataSize: UInt64 = 0x2000
    private static let totalSize = 0x5000

    func buildImage() -> BinaryImage {
        var data = Data(count: Self.totalSize)

        // Thin Mach-O 64 header with 3 segments: __TEXT (cstring), __TEXT_EXEC, __DATA.
        writeU32(0xFEED_FACF, to: &data, at: 0)
        writeU32(0x0100_000C, to: &data, at: 4)
        writeU32(3, to: &data, at: 16)
        writeU32(3 * 72, to: &data, at: 20)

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
        writeSegment(
            name: "__DATA",
            vmaddr: Self.textVMBase + Self.dataFileOffset,
            vmsize: Self.dataSize,
            fileoff: Self.dataFileOffset,
            filesize: Self.dataSize,
            initprot: 3,
            to: &data,
            at: 32 + 144
        )

        // 1. Anchor string in __TEXT + nx_fsw_prov_params_adjust_cb in __TEXT_EXEC.
        let strFO: UInt64 = 0x0400
        if !omitSkMaxFlowsString {
            let bytes = Array("sk_max_flows > 0 && sk_max_flows <= NX_FLOWADV_MAX\0".utf8)
            data.replaceSubrange(Int(strFO)..<(Int(strFO) + bytes.count), with: bytes)
        }
        let strVA = Self.textVMBase + strFO

        var pc: UInt64 = Self.execFileOffset + 0x100
        writeU32(ARM64.pacibsp, to: &data, at: pc); pc += 4
        if !omitFswSubtypeOverride {
            writeU32(0xF940_0048, to: &data, at: pc); pc += 4 // ldr x8, [x2]
            writeU32(patchOnlyFsw ? 0x5280_0049 : 0x5280_0029, to: &data, at: pc); pc += 4 // mov w9, #1/#2
            writeU32(0xB900_0109, to: &data, at: pc); pc += 4 // str w9, [x8]
        }
        writeU32(0xF940_0448, to: &data, at: pc); pc += 4 // ldr x8, [x2, #8]
        writeU32(0x5281_8809, to: &data, at: pc); pc += 4 // mov w9, #0xc40
        writeU32(0xB900_0109, to: &data, at: pc); pc += 4 // str w9, [x8]
        writeADRPAdd(reg: 0, targetVA: strVA, at: pc, into: &data); pc += 8
        writeU32(0xD65F_0FFF, to: &data, at: pc); pc += 4 // retab

        // 2. nx_dom_prov_attach + 5 callers + 5 nxdom structs.
        let attachFO: UInt64 = 0x1200
        let attachVA = Self.textVMBase + attachFO
        pc = attachFO
        writeU32(ARM64.pacibsp, to: &data, at: pc); pc += 4
        writeU32(0xB940_1809, to: &data, at: pc); pc += 4 // ldr w9, [x0, #0x18]
        writeU32(0x7100_153F, to: &data, at: pc); pc += 4 // cmp w9, #5
        writeU32(0x5400_0242, to: &data, at: pc); pc += 4 // b.hs
        writeU32(0xB940_1C09, to: &data, at: pc); pc += 4 // ldr w9, [x0, #0x1c]
        writeU32(0x5100_0529, to: &data, at: pc); pc += 4 // sub w9, w9, #1
        writeU32(0x7100_093F, to: &data, at: pc); pc += 4 // cmp w9, #2
        writeU32(0x5400_0282, to: &data, at: pc); pc += 4 // b.hs
        writeU32(0xB940_2009, to: &data, at: pc); pc += 4 // ldr w9, [x0, #0x20]
        writeU32(0x5100_0529, to: &data, at: pc); pc += 4 // sub w9, w9, #1
        writeU32(0x7100_093F, to: &data, at: pc); pc += 4 // cmp w9, #2
        writeU32(0x5400_02C2, to: &data, at: pc); pc += 4 // b.hs
        writeU32(0xD65F_0FFF, to: &data, at: pc); pc += 4

        let nxdomSpecs: [(type: UInt32, md: UInt32)] = [
            (3, 2), // fsw
            (0, 1), // upipe
            (1, 1), // kpipe
            (2, 2), // netif
            (4, 1), // monitor
        ]
        var nxdomBaseFO: UInt64 = Self.dataFileOffset
        pc = 0x1300
        writeU32(ARM64.pacibsp, to: &data, at: pc); pc += 4
        for spec in nxdomSpecs {
            let fo = nxdomBaseFO
            nxdomBaseFO += 0x100
            writeU32(0x1190_0000, to: &data, at: fo + 0x14)
            writeU32(spec.type, to: &data, at: fo + 0x18)
            writeU32(spec.md, to: &data, at: fo + 0x1C)
            writeU32(spec.md, to: &data, at: fo + 0x20)
            if omitMonitorCaller && spec.type == 4 { continue }
            writeADRPAdd(reg: 0, targetVA: Self.textVMBase + fo, at: pc, into: &data); pc += 8
            let bl = ARM64.encodeDirectBranch(
                link: true,
                instructionOffset: Self.textVMBase + pc,
                target: attachVA
            )!
            writeU32(bl, to: &data, at: pc); pc += 4
        }
        writeU32(0xD65F_0FFF, to: &data, at: pc); pc += 4

        // 3. srp_array (28 * 0x48 = 0x7e0) + copy loop.
        let srpFO: UInt64 = 0x3800
        let srpVA = Self.textVMBase + srpFO
        let targetIndices: Set<Int> = [9, 18, 19, 20]
        for i in 0..<28 {
            let entry = srpFO + UInt64(i * 0x48)
            writeU32(0x0090_0000, to: &data, at: entry + 0x04)
            let idxValue = (corruptSrpIndex && i == 18) ? UInt32(99) : UInt32(i)
            writeU32(idxValue, to: &data, at: entry + 0x08)
            if targetIndices.contains(i) {
                writeU32(1, to: &data, at: entry + 0x38)
                writeU32(1, to: &data, at: entry + 0x3C)
            }
        }
        pc = 0x1400
        writeU32(ARM64.pacibsp, to: &data, at: pc); pc += 4
        writeADRPAdd(reg: 9, targetVA: srpVA, at: pc, into: &data); pc += 8
        writeU32(ARM64.encodeAddImmediate(destination: 12, source: 9, immediate: 0x7E0)!, to: &data, at: pc); pc += 4
        writeU32(0x3CC4_85A0, to: &data, at: pc); pc += 4 // ldr q0, [x13], #0x48
        writeU32(ARM64.encodeAddImmediate(destination: 11, source: 11, immediate: 0x48)!, to: &data, at: pc); pc += 4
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
        to data: inout Data,
        at offset: UInt64
    ) {
        writeU32(0x19, to: &data, at: offset) // LC_SEGMENT_64
        writeU32(72, to: &data, at: offset + 4)
        var nameBytes = Array(name.utf8.prefix(16))
        while nameBytes.count < 16 { nameBytes.append(0) }
        data.replaceSubrange(Int(offset + 8)..<Int(offset + 24), with: nameBytes)
        writeU64(vmaddr, to: &data, at: offset + 24)
        writeU64(vmsize, to: &data, at: offset + 32)
        writeU64(fileoff, to: &data, at: offset + 40)
        writeU64(filesize, to: &data, at: offset + 48)
        writeU32(initprot, to: &data, at: offset + 56)
        writeU32(initprot, to: &data, at: offset + 60)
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
