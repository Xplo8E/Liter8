import XCTest
@testable import Liter8Core

final class KernelHybridHapticsResolverTests: XCTestCase {
    private static let real22H390Path =
        "/Users/tretrauit/Documents/code/firmware-research/22H390/22H390__iPhone11,6/kernelcache.release.iPhone11,2_4_6"
    private static let real24B156Path =
        "/Users/tretrauit/Documents/code/firmware-research/24B156/cryptex-sys/extracted/kc24.bin"
    private static let realBootRecordsPath =
        "/Users/tretrauit/Documents/code/firmware-research/work-d331pap-hybrid27/patch-records/boot-kernel.json"

    func testSyntheticResolvesAppliesAndReResolvesIdempotently() throws {
        let builder = SyntheticHapticsKernel()
        let image = try builder.buildImage()
        let resolver = KernelHybridHapticsResolver()

        let records = try resolver.resolve(in: image)
        XCTAssertEqual(records.count, Int(KernelHybridHapticsResolver.codeWordCount) + 2)
        XCTAssertEqual(Set(records.map(\.offset)).count, records.count)

        let expectedCave = builder.longCaveOffset + KernelHybridHapticsResolver.headSlackWords * 4
        XCTAssertEqual(records[0].offset, expectedCave)
        XCTAssertEqual(records[0].id, "kernel.hybrid-haptics.shim.0")
        XCTAssertEqual(records[26].id, "kernel.hybrid-haptics.shim.26")
        XCTAssertEqual(records[27].id, "kernel.hybrid-haptics.class-name")
        XCTAssertEqual(records[27].offset, expectedCave + 27 * 4)
        XCTAssertEqual(records[27].originalBytes, Data(count: Int(KernelHybridHapticsResolver.classNameByteCount)))
        XCTAssertEqual(records[27].replacementBytes, Data("AHSFirmwareReadyNotifier\0\0\0\0".utf8))
        XCTAssertEqual(records[28].id, "kernel.hybrid-haptics.temp-reporter-metaclass-ctor")

        // Verify key decoded ARM64 instructions inside the cave.
        XCTAssertEqual(records[0].replacementWord, 0xD503_237F)  // pacibsp
        XCTAssertEqual(records[11].replacementWord, 0xB400_0120) // cbz x0, +9 (-> [20])
        XCTAssertEqual(records[26].replacementWord, 0xD65F_0FFF) // retab

        // Verify ADR x1 at word [16] points exactly to word [27] (+0x2c bytes).
        let adrWord = try XCTUnwrap(records[16].replacementWord)
        let immlo = (adrWord >> 29) & 0x3
        let immhi = (adrWord >> 5) & 0x7_FFFF
        let adrImm = (immhi << 2) | immlo
        XCTAssertEqual(adrWord & 0x9F00_001F, 0x1000_0001) // ADR x1
        XCTAssertEqual(adrImm, 11 * 4)

        // Guarded apply succeeds on clean image.
        let first = try GuardedPatchApplier.apply(records, to: image)
        XCTAssertTrue(first.dispositions.values.allSatisfy { $0 == .applied })

        // Re-resolve on patched image yields identical records and reports alreadyApplied for all 29 records.
        let patched = BinaryImage(data: first.data)
        let again = try resolver.resolve(in: patched)
        XCTAssertEqual(again, records)
        let second = try GuardedPatchApplier.apply(again, to: patched)
        XCTAssertTrue(second.dispositions.values.allSatisfy { $0 == .alreadyApplied })
        XCTAssertEqual(second.data, first.data)
    }

    func testFailsClosedOnMissingKextDuplicateStringSmallKallocViewMismatchedMetaAndTinyCave() throws {
        let resolver = KernelHybridHapticsResolver()

        // Missing Callan kext fileset entry (e.g. 24B156 LEAP kernel).
        var noKext = SyntheticHapticsKernel()
        noKext.includeCallanKext = false
        XCTAssertThrowsError(try resolver.resolve(in: noKext.buildImage()))

        // Duplicate "AHSTemperatureReporter" cstring.
        var dupStr = SyntheticHapticsKernel()
        dupStr.duplicateTempReporterCString = true
        XCTAssertThrowsError(try resolver.resolve(in: dupStr.buildImage()))

        // Undersized kalloc_type_view (< 0x28).
        var tinyView = SyntheticHapticsKernel()
        tinyView.kallocViewSize = 0x20
        XCTAssertThrowsError(try resolver.resolve(in: tinyView.buildImage()))

        // kalloc_type_view smaller than AHSTemperatureReporter classSize (0xe8).
        var smallView = SyntheticHapticsKernel()
        smallView.kallocViewSize = 0x80
        XCTAssertThrowsError(try resolver.resolve(in: smallView.buildImage()))

        // alloc() referencing a different gMetaClass address.
        var wrongAllocMeta = SyntheticHapticsKernel()
        wrongAllocMeta.corruptAllocMetaRef = true
        XCTAssertThrowsError(try resolver.resolve(in: wrongAllocMeta.buildImage()))

        // Mismatched OSMetaClass::OSMetaClass target between AHSTemperatureReporter and Callan.
        var mismatchedCtor = SyntheticHapticsKernel()
        mismatchedCtor.mismatchCallanMetaCtor = true
        XCTAssertThrowsError(try resolver.resolve(in: mismatchedCtor.buildImage()))

        // Insufficient zero run for headSlack + shim + tailReserve.
        var tinyCave = SyntheticHapticsKernel()
        tinyCave.caveWords = 100
        XCTAssertThrowsError(try resolver.resolve(in: tinyCave.buildImage()))
    }

    func testFailsClosedOnCorruptedAppliedCave() throws {
        let builder = SyntheticHapticsKernel()
        let image = try builder.buildImage()
        let resolver = KernelHybridHapticsResolver()
        let records = try resolver.resolve(in: image)
        let applied = try GuardedPatchApplier.apply(records, to: image)

        // Corrupt cave prologue word [0] (must not fall back to clean branch).
        var corruptPrologue = applied.data
        let word0Off = Int(records[0].offset)
        corruptPrologue.replaceSubrange(word0Off..<(word0Off + 4), with: Data([0x1F, 0x20, 0x03, 0xD5]))
        XCTAssertThrowsError(try resolver.resolve(in: BinaryImage(data: corruptPrologue)))

        // Corrupt interior shim instruction word [5].
        var corruptCode = applied.data
        let word5Off = Int(records[5].offset)
        corruptCode.replaceSubrange(word5Off..<(word5Off + 4), with: Data([0x1F, 0x20, 0x03, 0xD5]))
        XCTAssertThrowsError(try resolver.resolve(in: BinaryImage(data: corruptCode)))

        // Corrupt trailing NUL terminator byte (byte 24 of the 28-byte class-name record).
        var corruptNul = applied.data
        let nulOff = Int(records[27].offset) + 24
        corruptNul[nulOff] = 0x41
        XCTAssertThrowsError(try resolver.resolve(in: BinaryImage(data: corruptNul)))
    }

    func testReal22H390Kernelcache() throws {
        guard FileManager.default.fileExists(atPath: Self.real22H390Path) else {
            throw XCTSkip("Private 22H390 kernelcache not present at \(Self.real22H390Path)")
        }
        let image = try BinaryImage(contentsOf: URL(fileURLWithPath: Self.real22H390Path))
        let resolver = KernelHybridHapticsResolver()
        let records = try resolver.resolve(in: image)
        XCTAssertEqual(records.count, 29)
        XCTAssertEqual(Set(records.map(\.offset)).count, 29)

        // Cross-check observed 22H390 discovery outputs and emitted encodings (evidence oracle, not runtime fallback).
        let expectedCaveOff = 0x00E4_8B98 + KernelHybridHapticsResolver.headSlackWords * 4
        XCTAssertEqual(records[0].offset, expectedCaveOff)
        XCTAssertEqual(records[7].replacementWord, 0x90FF_EB40)  // adrp x0, 0xfffffff007bb5000
        XCTAssertEqual(records[8].replacementWord, 0x911B_C000)  // add  x0, x0, #0x6f0
        XCTAssertEqual(records[10].replacementWord, 0x9418_5DC1) // bl   0xfffffff0084656c4 (OSObject::operator new)
        XCTAssertEqual(records[16].replacementWord, 0x1000_0161) // adr  x1, 0xfffffff007e4e004 ("AHSFirmwareReadyNotifier")
        XCTAssertEqual(records[18].replacementWord, 0x9418_4ECB) // bl   0xfffffff008461b0c (OSMetaClass::OSMetaClass)
        XCTAssertEqual(records[22].replacementWord, 0x9418_4EC7) // bl   0xfffffff008461b0c (OSMetaClass::OSMetaClass)
        XCTAssertEqual(records[27].replacementBytes, Data("AHSFirmwareReadyNotifier\0\0\0\0".utf8))
        XCTAssertEqual(records[28].offset, 0x01E9_4DA0)
        XCTAssertEqual(records[28].replacementWord, 0x97BE_D47E) // bl   0xfffffff007e4df98 (cave)

        // Guarded apply + idempotent re-resolve/re-apply.
        let first = try GuardedPatchApplier.apply(records, to: image)
        XCTAssertTrue(first.dispositions.values.allSatisfy { $0 == .applied })
        let patched = BinaryImage(data: first.data)
        let reResolved = try resolver.resolve(in: patched)
        XCTAssertEqual(reResolved, records)
        let second = try GuardedPatchApplier.apply(reResolved, to: patched)
        XCTAssertTrue(second.dispositions.values.allSatisfy { $0 == .alreadyApplied })
        XCTAssertEqual(second.data, first.data)

        // Verify zero overlap with all existing boot-hybrid-sep records if present.
        if FileManager.default.fileExists(atPath: Self.realBootRecordsPath) {
            let raw = try Data(contentsOf: URL(fileURLWithPath: Self.realBootRecordsPath))
            let obj = try JSONSerialization.jsonObject(with: raw) as? [[String: Any]]
                ?? ((try JSONSerialization.jsonObject(with: raw) as? [String: Any])?["records"] as? [[String: Any]])
                ?? []
            var existingRanges: [Range<UInt64>] = []
            for item in obj {
                if let id = item["id"] as? String, id.hasPrefix("kernel.hybrid-haptics.") {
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
                let byteLen: UInt64
                if let hex = item["replacementBytes"] as? String, hex.count >= 2 {
                    byteLen = UInt64(hex.count / 2)
                } else {
                    byteLen = 4
                }
                existingRanges.append(off..<(off + byteLen))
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

    func testReal24B156KernelcacheFailsClosed() throws {
        guard FileManager.default.fileExists(atPath: Self.real24B156Path) else {
            throw XCTSkip("Private 24B156 kernelcache not present at \(Self.real24B156Path)")
        }
        let image = try BinaryImage(contentsOf: URL(fileURLWithPath: Self.real24B156Path))
        let resolver = KernelHybridHapticsResolver()
        XCTAssertThrowsError(try resolver.resolve(in: image))
    }
}

// MARK: - Minimal MH_FILESET synthetic builder

private struct SyntheticHapticsKernel {
    var includeCallanKext = true
    var duplicateTempReporterCString = false
    var kallocViewSize: UInt32 = 0xE8
    var corruptAllocMetaRef = false
    var mismatchCallanMetaCtor = false
    var caveWords = 3354

    private let baseVA: UInt64 = 0xFFFF_FFF0_0700_0000
    private let kernelExecOff: UInt64 = 0x1000
    private let kernelExecSize: UInt64 = 0x8000
    let longCaveOffset: UInt64 = 0x1800
    private let osMetaCtorOff: UInt64 = 0x1100
    private let altMetaCtorOff: UInt64 = 0x1120
    private let osObjectNewOff: UInt64 = 0x1200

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

        // Top-level MH_FILESET header.
        let filesetCount: UInt32 = includeCallanKext ? 2 : 1
        let topNcmds: UInt32 = 2 + filesetCount
        writeU32(0, 0xFEED_FACF)
        writeU32(4, 0x0100_000C)
        writeU32(12, 0x0000_000C) // MH_FILESET
        writeU32(16, topNcmds)
        var cmdOff: UInt64 = 32

        writeU32(cmdOff, 0x19); writeU32(cmdOff + 4, 72)
        writeFixed16(cmdOff + 8, "__TEXT_EXEC")
        writeU64(cmdOff + 24, va(0x1000)); writeU64(cmdOff + 32, 0xB000)
        writeU64(cmdOff + 40, 0x1000); writeU64(cmdOff + 48, 0xB000)
        cmdOff += 72

        writeU32(cmdOff, 0x19); writeU32(cmdOff + 4, 72)
        writeFixed16(cmdOff + 8, "__DATA")
        writeU64(cmdOff + 24, va(0xC000)); writeU64(cmdOff + 32, 0x1000)
        writeU64(cmdOff + 40, 0xC000); writeU64(cmdOff + 48, 0x1000)
        cmdOff += 72

        // LC_FILESET_ENTRY for com.apple.kernel.
        let kernHdrOff: UInt64 = 0x9000
        let kernName = Data("com.apple.kernel\0".utf8)
        let kernCmdSize = UInt32((32 + kernName.count + 7) & ~7)
        writeU32(cmdOff, 0x8000_0035); writeU32(cmdOff + 4, kernCmdSize)
        writeU64(cmdOff + 8, va(kernHdrOff)); writeU64(cmdOff + 16, kernHdrOff); writeU32(cmdOff + 24, 32)
        buf.replaceSubrange(Int(cmdOff + 32)..<Int(cmdOff + 32 + UInt64(kernName.count)), with: kernName)
        cmdOff += UInt64(kernCmdSize)

        if includeCallanKext {
            let kextHdrOff: UInt64 = 0x9400
            let kextName = Data("com.apple.driver.AppleHapticsSupportCallan\0".utf8)
            let kextCmdSize = UInt32((32 + kextName.count + 7) & ~7)
            writeU32(cmdOff, 0x8000_0035); writeU32(cmdOff + 4, kextCmdSize)
            writeU64(cmdOff + 8, va(kextHdrOff)); writeU64(cmdOff + 16, kextHdrOff); writeU32(cmdOff + 24, 32)
            buf.replaceSubrange(Int(cmdOff + 32)..<Int(cmdOff + 32 + UInt64(kextName.count)), with: kextName)
            cmdOff += UInt64(kextCmdSize)
        }
        writeU32(20, UInt32(cmdOff - 32))

        // Inner com.apple.kernel Mach-O header with __TEXT_EXEC,__text covering 0x1000..0x9000.
        writeU32(kernHdrOff, 0xFEED_FACF); writeU32(kernHdrOff + 16, 1); writeU32(kernHdrOff + 20, 152)
        let ks = kernHdrOff + 32
        writeU32(ks, 0x19); writeU32(ks + 4, 152); writeFixed16(ks + 8, "__TEXT_EXEC")
        writeU64(ks + 24, va(kernelExecOff)); writeU64(ks + 32, kernelExecSize)
        writeU64(ks + 40, kernelExecOff); writeU64(ks + 48, kernelExecSize)
        writeU32(ks + 64, 1)
        writeFixed16(ks + 72, "__text"); writeFixed16(ks + 88, "__TEXT_EXEC")
        writeU64(ks + 104, va(kernelExecOff)); writeU64(ks + 112, kernelExecSize)
        writeU32(ks + 120, UInt32(kernelExecOff))

        // Fill kernel __text outside the zero run with NOPs so the cave starts cleanly at longCaveOffset.
        for o in stride(from: kernelExecOff, to: kernelExecOff + kernelExecSize, by: 4) {
            if o < longCaveOffset || o >= longCaveOffset + UInt64(caveWords * 4) {
                writeU32(o, ARM64.nop)
            }
        }
        writeU32(osMetaCtorOff, 0xD503_237F)
        writeU32(osMetaCtorOff + 4, 0xD65F_0FFF)
        writeU32(altMetaCtorOff, 0xD503_237F)
        writeU32(altMetaCtorOff + 4, 0xD65F_0FFF)
        writeU32(osObjectNewOff, 0xD503_237F)
        writeU32(osObjectNewOff + 4, 0xD65F_0FFF)

        guard includeCallanKext else {
            return BinaryImage(data: buf)
        }

        // Inner Callan kext Mach-O header with __TEXT,__cstring and __TEXT_EXEC,__text.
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
        let tempStrOff = kextCStrOff + 0x00
        let callanStrOff = kextCStrOff + 0x30
        writeCStr(tempStrOff, "AHSTemperatureReporter")
        if duplicateTempReporterCString {
            writeCStr(kextCStrOff + 0x80, "AHSTemperatureReporter")
        }
        writeCStr(callanStrOff, "AppleHapticsSupportCallan")

        // Data structures: metaVtabs, gMetaClass globals, GOT/local super, kalloc_type_view.
        let tempMetaVtab = dataOff + 0x000
        let callanMetaVtab = dataOff + 0x100
        let tempMetaObj = dataOff + 0x200
        let callanMetaObj = dataOff + 0x240
        let wrongMetaObj = dataOff + 0x280
        let superGot = dataOff + 0x2C0
        let localSuperObj = dataOff + 0x300
        let kallocView = dataOff + 0x400
        writeU32(kallocView + 0x2C, kallocViewSize)

        let tempAllocOff = kextTextOff + 0x200
        // OSMetaClass::alloc() lives at vtable slot 13 (+0x68).
        writeU64(tempMetaVtab + 13 * 8, va(tempAllocOff))

        // AHSTemperatureReporter::gMetaClass static constructor (external superclass via ADRP+LDR x2).
        let tempCtorOff = kextTextOff + 0x00
        writeU32(tempCtorOff + 0, 0xD503_237F)  // pacibsp
        writeU32(tempCtorOff + 4, 0xA9BF_7BFD)  // stp x29, x30, [sp, #-0x10]!
        writeU32(tempCtorOff + 8, 0x9100_03FD)  // mov x29, sp
        let tc = tempCtorOff + 12
        writeU32(tc + 0, ARM64.encodeADRP(register: 0, instructionOffset: va(tc + 0), target: va(tempMetaObj))!)
        writeU32(tc + 4, ARM64.encodeAddImmediate(destination: 0, source: 0, immediate: UInt32(va(tempMetaObj) & 0xFFF))!)
        writeU32(tc + 8, ARM64.encodeADRP(register: 1, instructionOffset: va(tc + 8), target: va(tempStrOff))!)
        writeU32(tc + 12, ARM64.encodeAddImmediate(destination: 1, source: 1, immediate: UInt32(va(tempStrOff) & 0xFFF))!)
        writeU32(tc + 16, ARM64.encodeADRP(register: 2, instructionOffset: va(tc + 16), target: va(superGot))!)
        let ldrImm = UInt32((va(superGot) & 0xFFF) / 8)
        writeU32(tc + 20, 0xF940_0042 | (ldrImm << 10))
        writeU32(tc + 24, ARM64.encodeMOVZ32(destination: 3, immediate: 0xE8)!)
        writeU32(tc + 28, ARM64.encodeDirectBranch(link: true, instructionOffset: va(tc + 28), target: va(osMetaCtorOff))!)
        let tempMvMinus10 = va(tempMetaVtab) - 0x10
        writeU32(tc + 32, ARM64.encodeADRP(register: 16, instructionOffset: va(tc + 32), target: tempMvMinus10)!)
        writeU32(tc + 36, ARM64.encodeAddImmediate(destination: 16, source: 16, immediate: UInt32(tempMvMinus10 & 0xFFF))!)
        writeU32(tc + 40, 0x9100_4210)
        writeU32(tc + 44, 0xAA00_03F1)
        writeU32(tc + 48, 0xF2F9_B431)
        writeU32(tc + 52, 0xDAC1_0A30)
        writeU32(tc + 56, 0xF900_0010)
        writeU32(tc + 60, 0xA8C1_7BFD)
        writeU32(tc + 64, 0xD65F_0FFF)

        // AppleHapticsSupportCallan::gMetaClass static constructor (same-kext superclass via ADRP+ADD x2).
        let callanCtorOff = kextTextOff + 0x80
        let cc = callanCtorOff + 12
        writeU32(callanCtorOff + 0, 0xD503_237F)
        writeU32(callanCtorOff + 4, 0xA9BF_7BFD)
        writeU32(callanCtorOff + 8, 0x9100_03FD)
        writeU32(cc + 0, ARM64.encodeADRP(register: 0, instructionOffset: va(cc + 0), target: va(callanMetaObj))!)
        writeU32(cc + 4, ARM64.encodeAddImmediate(destination: 0, source: 0, immediate: UInt32(va(callanMetaObj) & 0xFFF))!)
        writeU32(cc + 8, ARM64.encodeADRP(register: 1, instructionOffset: va(cc + 8), target: va(callanStrOff))!)
        writeU32(cc + 12, ARM64.encodeAddImmediate(destination: 1, source: 1, immediate: UInt32(va(callanStrOff) & 0xFFF))!)
        writeU32(cc + 16, ARM64.encodeADRP(register: 2, instructionOffset: va(cc + 16), target: va(localSuperObj))!)
        writeU32(cc + 20, ARM64.encodeAddImmediate(destination: 2, source: 2, immediate: UInt32(va(localSuperObj) & 0xFFF))!)
        writeU32(cc + 24, ARM64.encodeMOVZ32(destination: 3, immediate: 0x210)!)
        let callanTargetOff = mismatchCallanMetaCtor ? altMetaCtorOff : osMetaCtorOff
        writeU32(cc + 28, ARM64.encodeDirectBranch(link: true, instructionOffset: va(cc + 28), target: va(callanTargetOff))!)
        let callanMvMinus10 = va(callanMetaVtab) - 0x10
        writeU32(cc + 32, ARM64.encodeADRP(register: 16, instructionOffset: va(cc + 32), target: callanMvMinus10)!)
        writeU32(cc + 36, ARM64.encodeAddImmediate(destination: 16, source: 16, immediate: UInt32(callanMvMinus10 & 0xFFF))!)
        writeU32(cc + 40, 0x9100_4210)
        writeU32(cc + 44, 0xAA00_03F1)
        writeU32(cc + 48, 0xF2F9_B431)
        writeU32(cc + 52, 0xDAC1_0A30)
        writeU32(cc + 56, 0xF900_0010)
        writeU32(cc + 60, 0xA8C1_7BFD)
        writeU32(cc + 64, 0xD65F_0FFF)

        // AHSTemperatureReporter::MetaClass::alloc() body at tempAllocOff.
        let allocMetaTarget = corruptAllocMetaRef ? wrongMetaObj : tempMetaObj
        writeU32(tempAllocOff + 0, 0xD503_237F)  // pacibsp
        writeU32(tempAllocOff + 4, 0xA9BE_4FF4)  // stp x20, x19, [sp, #-0x20]!
        writeU32(tempAllocOff + 8, 0xA901_7BFD)  // stp x29, x30, [sp, #0x10]
        writeU32(tempAllocOff + 12, 0x9100_43FD) // add x29, sp, #0x10
        writeU32(tempAllocOff + 16, ARM64.encodeADRP(register: 0, instructionOffset: va(tempAllocOff + 16), target: va(kallocView))!)
        writeU32(tempAllocOff + 20, ARM64.encodeAddImmediate(destination: 0, source: 0, immediate: UInt32(va(kallocView) & 0xFFF))!)
        writeU32(tempAllocOff + 24, ARM64.encodeMOVZ32(destination: 1, immediate: 0xE8)!)
        writeU32(tempAllocOff + 28, ARM64.encodeDirectBranch(link: true, instructionOffset: va(tempAllocOff + 28), target: va(osObjectNewOff))!)
        writeU32(tempAllocOff + 32, 0xAA00_03F3) // mov x19, x0
        writeU32(tempAllocOff + 36, ARM64.encodeADRP(register: 20, instructionOffset: va(tempAllocOff + 36), target: va(allocMetaTarget))!)
        writeU32(tempAllocOff + 40, ARM64.encodeAddImmediate(destination: 20, source: 20, immediate: UInt32(va(allocMetaTarget) & 0xFFF))!)

        return BinaryImage(data: buf)
    }
}
