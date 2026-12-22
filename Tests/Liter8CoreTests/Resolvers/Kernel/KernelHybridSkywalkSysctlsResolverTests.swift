import Foundation
import XCTest
@testable import Liter8Core

final class KernelHybridSkywalkSysctlsResolverTests: XCTestCase {
    private static let real22H390KernelPath =
        "/Users/tretrauit/Documents/code/firmware-research/22H390/22H390__iPhone11,6/kernelcache.release.iPhone11,2_4_6"
    private static let real24B156KernelPath =
        "/Users/tretrauit/.t3/userdata/providers/antigravity/7be9b928ae8cba283f02640839db79b9ad29c4740201527659e873129d9e1991/antigravity-acp/brain/bad08804-4357-4df6-a5ca-bcf7d4f7f507/scratch/kernelcache.release.iphone12.decompressed"

    func testFieldMapAndExtraDefaultsInvariants() {
        XCTAssertEqual(KernelHybridSkywalkSysctlsResolver.fieldMap.count, 86)
        XCTAssertEqual(KernelHybridSkywalkSysctlsResolver.extraDefaults.count, 42)
        XCTAssertEqual(KernelHybridSkywalkSysctlsResolver.shimWordCount, 118)

        let byName = Dictionary(uniqueKeysWithValues: KernelHybridSkywalkSysctlsResolver.fieldMap.map { ($0.name, $0) })
        XCTAssertEqual(byName["win_scale_factor"]?.oldOff, 0x0B8)
        XCTAssertEqual(byName["win_scale_factor"]?.newOff, 0x0B4)
        XCTAssertEqual(byName["keepinit"]?.oldOff, 0x0BC)
        XCTAssertEqual(byName["keepinit"]?.newOff, 0x0B8)
        XCTAssertEqual(byName["keepidle"]?.oldOff, 0x0C0)
        XCTAssertEqual(byName["keepidle"]?.newOff, 0x0BC)
        XCTAssertEqual(byName["keepintvl"]?.oldOff, 0x0C4)
        XCTAssertEqual(byName["keepintvl"]?.newOff, 0x0C0)
        XCTAssertEqual(byName["keepcnt"]?.oldOff, 0x0C8)
        XCTAssertEqual(byName["keepcnt"]?.newOff, 0x0C4)
        XCTAssertEqual(byName["fastopen"]?.oldOff, 0x0A0)
        XCTAssertEqual(byName["fastopen"]?.newOff, 0x09C)
        XCTAssertNil(byName["ecn_initiate_out"]?.newOff)
        XCTAssertNil(byName["ecn_negotiate_in"]?.newOff)
        XCTAssertNil(byName["microuptime_init"]?.newOff)
        XCTAssertNil(byName["now_init"]?.newOff)

        let extras = Dictionary(uniqueKeysWithValues: KernelHybridSkywalkSysctlsResolver.extraDefaults.map { ($0.offset, $0.value) })
        XCTAssertEqual(extras[0x05C], 1)   // ecn
        XCTAssertEqual(extras[0x130], 1)   // prr
        XCTAssertEqual(extras[0x16C], 2)   // recv_bg_algo (rLEDBAT)
        XCTAssertEqual(extras[0x1F0], 1)   // throttle_best_effort
        XCTAssertEqual(Set(extras.keys).count, extras.count)
        let mappedDestinations = Set(KernelHybridSkywalkSysctlsResolver.fieldMap.compactMap { $0.newOff.map { UInt16($0) } })
        XCTAssertTrue(mappedDestinations.isDisjoint(with: Set(extras.keys)), "extraDefaults must not overwrite remapped fields")
    }

    func testResolvesAppliesAndReResolvesIdempotentlyOnSyntheticKernel() throws {
        let image = SyntheticSkywalkSysctlsKernel().buildImage()
        let resolver = KernelHybridSkywalkSysctlsResolver()

        let records = try resolver.resolve(in: image)
        XCTAssertEqual(records.count, 190) // 54 shifted + 9 dropped + 1 tail + 4 direct + 4 handlers + 118 cave
        XCTAssertEqual(Set(records.map(\.offset)).count, 190)
        XCTAssertEqual(Set(records.map(\.id)).count, 190)
        XCTAssertTrue(records.allSatisfy { $0.id.hasPrefix("kernel.hybrid-skywalk-sysctls.") })
        XCTAssertTrue(records.allSatisfy { $0.originalBytes.count == 4 && $0.replacementBytes.count == 4 })

        let keepinit = try XCTUnwrap(records.first { $0.id == "kernel.hybrid-skywalk-sysctls.init.keepinit" })
        // str w9, [x8, #0xbc] -> str w9, [x8, #0xb8]
        XCTAssertEqual(keepinit.originalBytes, withUnsafeBytes(of: UInt32(0xB900_BD09).littleEndian) { Data($0) })
        XCTAssertEqual(keepinit.replacementBytes, withUnsafeBytes(of: UInt32(0xB900_B909).littleEndian) { Data($0) })

        let applied = try GuardedPatchApplier.apply(records, to: image)
        XCTAssertTrue(applied.dispositions.values.allSatisfy { $0 == .applied })

        let patched = BinaryImage(data: applied.data)
        let reresolved = try resolver.resolve(in: patched)
        XCTAssertEqual(reresolved, records)

        let reapplied = try GuardedPatchApplier.apply(reresolved, to: patched)
        XCTAssertEqual(reapplied.data, applied.data)
        XCTAssertTrue(reapplied.dispositions.values.allSatisfy { $0 == .alreadyApplied })
    }

    func testFailsClosedOnMissingAnchorString() {
        var builder = SyntheticSkywalkSysctlsKernel()
        builder.omitAllocString = true
        XCTAssertThrowsError(try KernelHybridSkywalkSysctlsResolver().resolve(in: builder.buildImage())) { error in
            guard case PatchfinderError.missingAnchor = error else {
                return XCTFail("expected missingAnchor, got \(error)")
            }
        }
    }

    func testFailsClosedOnRenamedOidField() {
        var builder = SyntheticSkywalkSysctlsKernel()
        builder.renameKeepinitOid = true
        XCTAssertThrowsError(try KernelHybridSkywalkSysctlsResolver().resolve(in: builder.buildImage())) { error in
            guard case PatchfinderError.noCandidate(let msg) = error else {
                return XCTFail("expected noCandidate, got \(error)")
            }
            XCTAssertTrue(msg.contains("keepinit"), "unexpected message: \(msg)")
        }
    }

    func testFailsClosedOnMixedCleanAndPatchedState() {
        var builder = SyntheticSkywalkSysctlsKernel()
        builder.patchOnlyKeepinit = true
        XCTAssertThrowsError(try KernelHybridSkywalkSysctlsResolver().resolve(in: builder.buildImage())) { error in
            guard case PatchfinderError.noCandidate(let msg) = error else {
                return XCTFail("expected noCandidate, got \(error)")
            }
            XCTAssertTrue(msg.contains("mixed Skywalk sysctls patch state"), "unexpected message: \(msg)")
        }
    }

    func testFailsClosedOnUnexpectedExtraGlobalRef() {
        var builder = SyntheticSkywalkSysctlsKernel()
        builder.addExtraGlobalRef = true
        XCTAssertThrowsError(try KernelHybridSkywalkSysctlsResolver().resolve(in: builder.buildImage())) { error in
            guard case PatchfinderError.noCandidate(let msg) = error else {
                return XCTFail("expected noCandidate, got \(error)")
            }
            XCTAssertTrue(msg.contains("expected exact 11 references"), "unexpected message: \(msg)")
        }
    }

    func testResolvesAll190RecordsAndCaveBoundsOnReal22H390Kernelcache() throws {
        guard FileManager.default.fileExists(atPath: Self.real22H390KernelPath) else {
            throw XCTSkip("Private 22H390 kernelcache not available")
        }
        let image = try BinaryImage(contentsOf: URL(fileURLWithPath: Self.real22H390KernelPath))
        let resolver = KernelHybridSkywalkSysctlsResolver()
        let records = try resolver.resolve(in: image)

        XCTAssertEqual(records.count, 190)
        XCTAssertEqual(Set(records.map(\.offset)).count, 190)

        // All cave words must stay strictly inside com.apple.kernel.__TEXT_EXEC,__text (0xe44000..<0x1629bcc).
        let caveRecords = records.filter { $0.id.hasPrefix("kernel.hybrid-skywalk-sysctls.cave.") }
        XCTAssertEqual(caveRecords.count, 118)
        for rec in caveRecords {
            XCTAssertGreaterThanOrEqual(rec.offset, 0x00E4_4000)
            XCTAssertLessThanOrEqual(rec.offset + 4, 0x0162_9BCC)
        }

        // Verify remap table bytes inside cave directly.
        let caveBase = try XCTUnwrap(caveRecords.first { $0.id == "kernel.hybrid-skywalk-sysctls.cave.0" }?.offset)
        let remapBase = caveBase + UInt64(9 + 42) * 4
        let applied = try GuardedPatchApplier.apply(records, to: image)
        let patched = BinaryImage(data: applied.data)
        XCTAssertEqual(patched.data[Int(remapBase + 0x000 / 4)], 0xFF) // version protected
        XCTAssertEqual(patched.data[Int(remapBase + 0x058 / 4)], UInt8(0x58 / 4))
        XCTAssertEqual(patched.data[Int(remapBase + 0x05C / 4)], 0xFF) // ecn_initiate_out dropped
        XCTAssertEqual(patched.data[Int(remapBase + 0x060 / 4)], 0xFF) // ecn_negotiate_in dropped
        XCTAssertEqual(patched.data[Int(remapBase + 0x0B8 / 4)], UInt8(0xB4 / 4)) // win_scale_factor
        XCTAssertEqual(patched.data[Int(remapBase + 0x0BC / 4)], UInt8(0xB8 / 4)) // keepinit
        XCTAssertEqual(patched.data[Int(remapBase + 0x0C0 / 4)], UInt8(0xBC / 4)) // keepidle
        XCTAssertEqual(patched.data[Int(remapBase + 0x0C4 / 4)], UInt8(0xC0 / 4)) // keepintvl
        XCTAssertEqual(patched.data[Int(remapBase + 0x0C8 / 4)], UInt8(0xC4 / 4)) // keepcnt
        XCTAssertEqual(patched.data[Int(remapBase + 0x0F0 / 4)], 0xFF) // microuptime_init dropped
        XCTAssertEqual(patched.data[Int(remapBase + 0x0F4 / 4)], 0xFF) // now_init dropped
        XCTAssertEqual(patched.data[Int(remapBase + 0x158 / 4)], UInt8(0x140 / 4)) // link_heuristics_rto_min

        // Verify handler #1 and #2 trampolines return via `mov w0, #0` (0x52800000).
        let layout = try MachOLayout(image: image)
        for (trampIdx, endWordOff) in [(1, 9 + 42 + 22 + 12 + 10), (2, 9 + 42 + 22 + 12 + 11 + 10)] {
            let bFO = caveBase + UInt64(endWordOff * 4)
            let bWord = try patched.readUInt32(at: bFO)
            let bVA = try XCTUnwrap(layout.virtualAddress(forFileOffset: bFO))
            let dstVA = try XCTUnwrap(ARM64.directBranchTarget(instruction: bWord, at: bVA), "handler #\(trampIdx) tail is not a direct branch")
            let dstFO = try XCTUnwrap(layout.fileOffset(forVirtualAddress: dstVA))
            XCTAssertEqual(try image.readUInt32(at: dstFO), 0x5280_0000, "handler #\(trampIdx) must preserve mov w0, #0")
        }

        // Re-resolve & re-apply idempotently.
        let reresolved = try resolver.resolve(in: patched)
        XCTAssertEqual(reresolved, records)
        let reapplied = try GuardedPatchApplier.apply(reresolved, to: patched)
        XCTAssertTrue(reapplied.dispositions.values.allSatisfy { $0 == .alreadyApplied })

        // Verify non-hybrid boot-sep remains unchanged at 274 records.
        let bootSep = try KernelBootWithSEPResolver().resolve(in: image)
        XCTAssertEqual(bootSep.count, 274)

        // Verify full boot-hybrid-sep composes cleanly with zero overlap.
        // 2223 before KernelHybridBatteryPackResolver dropped its Round 7 child-iterator
        // mirror, then +10 for its PackID/BankID publishes on AppleBatteryAuth::start
        // (126 -> 136 shim words).
        let hybrid = try KernelBootHybridSEPResolver().resolve(in: image)
        XCTAssertEqual(hybrid.count, 2115)
        XCTAssertEqual(Set(hybrid.map(\.offset)).count, 2115)
    }

    func testFailsClosedOnReal24B156Kernelcache() throws {
        guard FileManager.default.fileExists(atPath: Self.real24B156KernelPath) else {
            throw XCTSkip("Private 24B156 kernelcache not available")
        }
        let image = try BinaryImage(contentsOf: URL(fileURLWithPath: Self.real24B156KernelPath))
        XCTAssertThrowsError(try KernelHybridSkywalkSysctlsResolver().resolve(in: image))
    }
}

// MARK: - Synthetic fileset kernel builder

private struct SyntheticSkywalkSysctlsKernel {
    var omitAllocString = false
    var renameKeepinitOid = false
    var patchOnlyKeepinit = false
    var addExtraGlobalRef = false

    private let baseVA: UInt64 = 0xFFFF_FFF0_0700_4000
    private let textVA: UInt64 = 0xFFFF_FFF0_0700_8000
    private let textFO: UInt64 = 0x4000
    private let textSize: UInt64 = 0x4000
    private let execVA: UInt64 = 0xFFFF_FFF0_0700_C000
    private let execFO: UInt64 = 0x8000
    private let execSize: UInt64 = 0x8000
    private let dataVA: UInt64 = 0xFFFF_FFF0_0701_4000
    private let dataFO: UInt64 = 0x10000
    private let dataSize: UInt64 = 0x4000
    private let totalSize = 0x14000

    private let globalPtrVA: UInt64 = 0xFFFF_FFF0_0701_54E0
    private let globalSizeVA: UInt64 = 0xFFFF_FFF0_0701_5510

    func buildImage() -> BinaryImage {
        var bytes = Data(count: totalSize)
        func writeU32(_ val: UInt32, at fo: UInt64) {
            var le = val.littleEndian
            bytes.replaceSubrange(Int(fo)..<Int(fo + 4), with: Data(bytes: &le, count: 4))
        }
        func writeU64(_ val: UInt64, at fo: UInt64) {
            var le = val.littleEndian
            bytes.replaceSubrange(Int(fo)..<Int(fo + 8), with: Data(bytes: &le, count: 8))
        }
        func writeBytes(_ data: Data, at fo: UInt64) {
            bytes.replaceSubrange(Int(fo)..<Int(fo + UInt64(data.count)), with: data)
        }
        func fixed16(_ s: String) -> Data {
            var d = Data(s.utf8)
            if d.count < 16 { d.append(Data(count: 16 - d.count)) }
            return d.prefix(16)
        }
        func encodeADRP(rd: UInt32, from pc: UInt64, to target: UInt64) -> UInt32 {
            ARM64.encodeADRP(register: rd, instructionOffset: pc, target: target)!
        }
        func encodeADD(rd: UInt32, rn: UInt32, imm: UInt32) -> UInt32 {
            ARM64.encodeAddImmediate(destination: rd, source: rn, immediate: imm)!
        }
        func encodeBL(from pc: UInt64, to target: UInt64) -> UInt32 {
            let delta = Int64(bitPattern: target &- pc) / 4
            return 0x9400_0000 | (UInt32(bitPattern: Int32(delta)) & 0x03FF_FFFF)
        }
        func encodeB(from pc: UInt64, to target: UInt64) -> UInt32 {
            ARM64.encodeDirectBranch(link: false, instructionOffset: pc, target: target)!
        }

        // Top-level Mach-O header (MH_FILESET): 3 top-level LC_SEGMENT_64 + 1 LC_FILESET_ENTRY.
        let topNcmds: UInt32 = 4
        writeU32(0xFEED_FACF, at: 0)
        writeU32(0x0100_000C, at: 4)
        writeU32(0x0000_0002, at: 8)
        writeU32(12, at: 12) // MH_FILESET
        writeU32(topNcmds, at: 16)
        var lcOff: UInt64 = 32
        func emitSeg(_ name: String, vm: UInt64, fo: UInt64, sz: UInt64) {
            writeU32(0x19, at: lcOff)
            writeU32(72, at: lcOff + 4)
            writeBytes(fixed16(name), at: lcOff + 8)
            writeU64(vm, at: lcOff + 24)
            writeU64(sz, at: lcOff + 32)
            writeU64(fo, at: lcOff + 40)
            writeU64(sz, at: lcOff + 48)
            lcOff += 72
        }
        emitSeg("__TEXT", vm: baseVA, fo: 0, sz: textSize + 0x4000)
        emitSeg("__TEXT_EXEC", vm: execVA, fo: execFO, sz: execSize)
        emitSeg("__DATA", vm: dataVA, fo: dataFO, sz: dataSize)

        // LC_FILESET_ENTRY pointing to embedded com.apple.kernel Mach-O at fileoff 0x1000.
        let kMachOFO: UInt64 = 0x1000
        let kEntryName = Data("com.apple.kernel\0".utf8)
        let kEntryCmdSize = UInt32((32 + kEntryName.count + 7) & ~7)
        writeU32(0x8000_0035, at: lcOff)
        writeU32(kEntryCmdSize, at: lcOff + 4)
        writeU64(baseVA + kMachOFO, at: lcOff + 8)
        writeU64(kMachOFO, at: lcOff + 16)
        writeU32(32, at: lcOff + 24)
        writeBytes(kEntryName, at: lcOff + 32)

        // Embedded com.apple.kernel header with __TEXT_EXEC segment + __text section.
        writeU32(0xFEED_FACF, at: kMachOFO)
        writeU32(0x0100_000C, at: kMachOFO + 4)
        writeU32(1, at: kMachOFO + 16)
        let kLC = kMachOFO + 32
        writeU32(0x19, at: kLC)
        writeU32(72 + 80, at: kLC + 4)
        writeBytes(fixed16("__TEXT_EXEC"), at: kLC + 8)
        writeU64(execVA, at: kLC + 24)
        writeU64(execSize, at: kLC + 32)
        writeU64(execFO, at: kLC + 40)
        writeU64(execSize, at: kLC + 48)
        writeU32(1, at: kLC + 64)
        let sect = kLC + 72
        writeBytes(fixed16("__text"), at: sect)
        writeBytes(fixed16("__TEXT_EXEC"), at: sect + 16)
        writeU64(execVA, at: sect + 32)
        writeU64(execSize, at: sect + 40)
        writeU32(UInt32(execFO), at: sect + 48)

        // Anchor string in __TEXT.
        let allocStrFO = textFO + 0x100
        let allocStrVA = textVA + 0x100
        if !omitAllocString {
            writeBytes(Data("failed to allocate global sysctls region @%s:%d\0".utf8), at: allocStrFO)
        }

        // Write sysctl_oid names and structs in __DATA.
        var strCursorFO = textFO + 0x200
        var oidVAs: [UInt64] = []
        for (i, spec) in KernelHybridSkywalkSysctlsResolver.fieldMap.enumerated() {
            let name = (renameKeepinitOid && spec.name == "keepinit") ? "keepinit_renamed" : spec.name
            let nBytes = Data((name + "\0").utf8)
            let nameVA = textVA + (strCursorFO - textFO)
            writeBytes(nBytes, at: strCursorFO)
            strCursorFO += UInt64((nBytes.count + 3) & ~3)

            let oidFO = dataFO + 0x100 + UInt64(i * 0x30)
            let oidVA = dataVA + 0x100 + UInt64(i * 0x30)
            writeU64(nameVA - baseVA, at: oidFO + 0x28) // base + 0x18 (oid) + 0x10 (oid_name)
            oidVAs.append(oidVA)
        }

        // Layout code in __TEXT_EXEC:
        //   0x0000: alloc func (ref #1 store + bl init + allocStr xref)
        //   0x0100: sk_sysctls_init (ref #2 load + 86 fields + ret)
        //   0x0900: region copy (ref #3 load)
        //   0x0940: dynamic handlers #0..#3 (refs #4..#7)
        //   0x0A80: direct writes #0..#3 (refs #8..#11)
        //   0x1000..0x7FFF: zero-filled cave run (7168 words > 2560 + 118 + 640)
        let initFO = execFO + 0x100
        let initVA = execVA + 0x100

        // 1. Alloc function (ref #1 store)
        var p = execFO
        writeU32(encodeADRP(rd: 8, from: execVA, to: globalPtrVA), at: p); p += 4
        writeU32(0xF900_0100 | ((UInt32((globalPtrVA & 0xFFF) >> 3)) << 10) | (8 << 5), at: p); p += 4 // str x0, [x8, #0x4e0]
        writeU32(encodeADRP(rd: 8, from: execVA + 8, to: globalSizeVA), at: p); p += 4
        writeU32(0x5288_0009, at: p); p += 4 // mov w9, #0x4000
        writeU32(0xB900_0109 | ((UInt32((globalSizeVA & 0xFFF) >> 2)) << 10) | (8 << 5), at: p); p += 4
        writeU32(0xB400_0040, at: p); p += 4 // cbz x0, +8
        writeU32(encodeBL(from: execVA + 24, to: initVA), at: p); p += 4
        writeU32(encodeADRP(rd: 0, from: execVA + 28, to: allocStrVA), at: p); p += 4
        writeU32(encodeADD(rd: 0, rn: 0, imm: UInt32(allocStrVA & 0xFFF)), at: p); p += 4

        // 2. sk_sysctls_init (ref #2 load)
        p = initFO
        writeU32(encodeADRP(rd: 8, from: initVA, to: globalPtrVA), at: p); p += 4
        writeU32(0xF940_0108 | ((UInt32((globalPtrVA & 0xFFF) >> 3)) << 10) | (8 << 5), at: p); p += 4
        writeU32(0x5280_0069, at: p); p += 4 // mov w9, #3
        writeU32(0xB900_0109, at: p); p += 4 // str w9, [x8]
        for (i, spec) in KernelHybridSkywalkSysctlsResolver.fieldMap.enumerated() {
            let pc = execVA + (p - execFO)
            writeU32(encodeADRP(rd: 9, from: pc, to: oidVAs[i]), at: p); p += 4
            writeU32(encodeADD(rd: 9, rn: 9, imm: UInt32(oidVAs[i] & 0xFFF)), at: p); p += 4
            writeU32(0xF940_0D29, at: p); p += 4 // ldr x9, [x9, #0x18]
            let offToStore = (patchOnlyKeepinit && spec.name == "keepinit") ? spec.newOff! : spec.oldOff
            writeU32(0xB900_0109 | ((offToStore >> 2) << 10), at: p); p += 4
        }
        writeU32(0xD65F_03C0, at: p) // ret

        // 3. Region copy (ref #3 load)
        let regFO = execFO + 0x900
        let regVA = execVA + 0x900
        writeU32(encodeADRP(rd: 8, from: regVA, to: globalPtrVA), at: regFO)
        writeU32(0xF940_0108 | ((UInt32((globalPtrVA & 0xFFF) >> 3)) << 10) | (8 << 5), at: regFO + 4)
        writeU32(0xF900_BE68, at: regFO + 8) // str x8, [x19, #0x178]

        // 4. Dynamic handlers #0..#3 (refs #4..#7)
        func emitHandler(at fo: UInt64, baseReg: UInt32, offReg: UInt32, ptrOrVal: UInt32, variantA: Bool) {
            let va = execVA + (fo - execFO)
            var c = fo
            writeU32(0x7105_701F | (offReg << 5), at: c); c += 4 // cmp wOff, #0x15c
            writeU32(0x5400_0108, at: c); c += 4                 // b.hi +0x20
            writeU32(encodeADRP(rd: baseReg, from: execVA + (c - execFO), to: globalPtrVA), at: c); c += 4
            writeU32(0xF940_0000 | ((UInt32((globalPtrVA & 0xFFF) >> 3)) << 10) | (baseReg << 5) | baseReg, at: c); c += 4
            // padding to +0x18 from refFO
            for _ in 0..<4 { writeU32(0xD503_201F, at: c); c += 4 }
            let s0: UInt32 = variantA ? 9 : 10
            writeU32(0x2A00_03E0 | (offReg << 16) | s0, at: c); c += 4 // mov wS0, wOff
            writeU32(0x8B00_0000 | (s0 << 16) | (baseReg << 5) | baseReg, at: c); c += 4
            writeU32(0x9240_0400 | (baseReg << 5) | s0, at: c); c += 4
            writeU32(0xB500_0000 | s0, at: c); c += 4
            if variantA {
                writeU32(0xB940_0000 | (ptrOrVal << 5) | s0, at: c); c += 4
                writeU32(0xB900_0000 | (baseReg << 5) | s0, at: c); c += 4
            } else {
                writeU32(0xB900_0000 | (baseReg << 5) | ptrOrVal, at: c); c += 4
                writeU32(encodeB(from: execVA + (c - execFO), to: va + 0x40), at: c); c += 4
            }
            _ = va
        }
        emitHandler(at: execFO + 0x940, baseReg: 8, offReg: 20, ptrOrVal: 19, variantA: true)
        emitHandler(at: execFO + 0x990, baseReg: 9, offReg: 20, ptrOrVal: 8, variantA: false)
        emitHandler(at: execFO + 0x9E0, baseReg: 9, offReg: 19, ptrOrVal: 8, variantA: false)
        emitHandler(at: execFO + 0xA30, baseReg: 9, offReg: 19, ptrOrVal: 8, variantA: false)

        // 5. Direct writes #0..#3 (refs #8..#11)
        func emitDirect(at fo: UInt64, baseReg: UInt32, storeWord: UInt32, prevInbound: Bool) {
            var c = fo
            if prevInbound {
                writeU32(0xB901_A928, at: c - 4)
            }
            writeU32(encodeADRP(rd: baseReg, from: execVA + (c - execFO), to: globalPtrVA), at: c); c += 4
            writeU32(0xF940_0000 | ((UInt32((globalPtrVA & 0xFFF) >> 3)) << 10) | (baseReg << 5) | baseReg, at: c); c += 4
            writeU32(0xD503_201F, at: c); c += 4
            writeU32(0xD503_201F, at: c); c += 4
            writeU32(0xD503_201F, at: c); c += 4
            writeU32(0xD503_201F, at: c); c += 4
            writeU32(0xB400_0040 | baseReg, at: c); c += 4
            writeU32(storeWord, at: c); c += 4
            writeU32(encodeB(from: execVA + (c - execFO), to: execVA + (c - execFO) + 8), at: c)
        }
        emitDirect(at: execFO + 0xA80, baseReg: 10, storeWord: 0x291E_2149, prevInbound: false) // stp w9, w8, [x10, #0xf0]
        emitDirect(at: execFO + 0xAC0, baseReg: 9, storeWord: 0xB900_5D28, prevInbound: false)  // str w8, [x9, #0x5c]
        emitDirect(at: execFO + 0xB00, baseReg: 9, storeWord: 0xB900_5D28, prevInbound: false)  // str w8, [x9, #0x5c]
        emitDirect(at: execFO + 0xB40, baseReg: 9, storeWord: 0xB900_6128, prevInbound: true)   // str w8, [x9, #0x60]

        if addExtraGlobalRef {
            let extraFO = execFO + 0xB80
            let extraVA = execVA + 0xB80
            writeU32(encodeADRP(rd: 8, from: extraVA, to: globalPtrVA), at: extraFO)
            writeU32(0xF940_0108 | ((UInt32((globalPtrVA & 0xFFF) >> 3)) << 10) | (8 << 5), at: extraFO + 4)
        }

        return BinaryImage(data: bytes)
    }
}
