import Foundation
import Liter8Core
import XCTest

final class KernelHybridPosixSpawnResolverTests: XCTestCase {
    private static let real22H390KernelPath =
        "/Users/tretrauit/Documents/code/firmware-research/22H390/22H390__iPhone11,6/kernelcache.release.iPhone11,2_4_6"

    private func buildSyntheticMachO(
        textWords: [UInt32]
    ) -> BinaryImage {
        let textFileOff: UInt64 = 0x1000
        let textSize = UInt64(textWords.count * 4)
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

        // Mach-O 64-bit header (MH_EXECUTE, ARM64)
        writeU32(0xFEED_FACF, at: 0)
        writeU32(0x0100_000C, at: 4)
        writeU32(0, at: 8)
        writeU32(2, at: 12)
        writeU32(1, at: 16)    // ncmds = 1
        writeU32(152, at: 20)  // sizeofcmds = 72 + 80
        writeU32(0, at: 24)
        writeU32(0, at: 28)

        // LC_SEGMENT_64 __TEXT_EXEC
        let segOff = 32
        writeU32(0x19, at: segOff)
        writeU32(152, at: segOff + 4)
        data.replaceSubrange((segOff + 8)..<(segOff + 19), with: Data("__TEXT_EXEC".utf8))
        writeU64(vmBase + textFileOff, at: segOff + 24)
        writeU64((textSize + 0xFFF) & ~0xFFF, at: segOff + 32)
        writeU64(textFileOff, at: segOff + 40)
        writeU64(textSize, at: segOff + 48)
        writeU32(5, at: segOff + 56) // maxprot
        writeU32(5, at: segOff + 60) // initprot
        writeU32(1, at: segOff + 64) // nsects
        writeU32(0, at: segOff + 68)

        // Section __text
        let secOff = segOff + 72
        data.replaceSubrange(secOff..<(secOff + 6), with: Data("__text".utf8))
        data.replaceSubrange((secOff + 16)..<(secOff + 27), with: Data("__TEXT_EXEC".utf8))
        writeU64(vmBase + textFileOff, at: secOff + 32)
        writeU64(textSize, at: secOff + 40)
        writeU32(UInt32(textFileOff), at: secOff + 48)
        writeU32(2, at: secOff + 52)
        writeU32(0x8000_0400, at: secOff + 64)

        for (i, w) in textWords.enumerated() {
            writeU32(w, at: Int(textFileOff) + i * 4)
        }
        return BinaryImage(data: data)
    }

    private func makeValidSequenceWords() -> [UInt32] {
        // Layout (word indices):
        //  0: resumeTarget (`nop`)
        //  1: `ldr w8, [x8, #0x98]`        (0xb9409908)
        //  2: `cmp w8, #0x2`               (0x7100091f)
        //  3: `b.hi +7` (-> word 10)       (0x540000e8)
        //  4: `add x8, x19, #0x616`        (0x91185a68)
        //  5: `mov w9, #0x4`               (0x52800089)
        //  6: `b.ne +6` (-> word 12)       (0x540000c1)
        //  7: `ldseth w9, w8, [x8]`        (0x78293108)
        //  8: `b -8` (-> word 0)           (0x17fffff8)
        //  9: `nop`
        // 10: `mov w21, #0x0`              (0x52800015)
        // 11: `mov w28, #0x16`             (0x528002dc)
        // 12: `ldclrh w9, w8, [x8]`        (0x78291108)
        // 13: `b -13` (-> word 0)          (0x17fffff3)
        return [
            0xD503_201F,
            0xB940_9908,
            0x7100_091F,
            0x5400_00E8,
            0x9118_5A68,
            0x5280_0089,
            0x5400_00C1,
            0x7829_3108,
            0x17FF_FFF8,
            0xD503_201F,
            0x5280_0015,
            0x5280_02DC,
            0x7829_1108,
            0x17FF_FFF3,
        ]
    }

    func testResolvesAppliesAndReappliesIdempotentlyOnSyntheticImage() throws {
        let image = buildSyntheticMachO(textWords: makeValidSequenceWords())
        let resolver = KernelHybridPosixSpawnResolver()
        let records = try resolver.resolve(in: image)

        XCTAssertEqual(records.count, 1)
        XCTAssertEqual(records[0].id, "kernel.hybrid-posix-spawn.allow-extended-dataless-iopolicy")
        XCTAssertEqual(records[0].offset, 0x1000 + 3 * 4)
        XCTAssertEqual(records[0].originalBytes, Data([0xE8, 0x00, 0x00, 0x54]))
        XCTAssertEqual(records[0].replacementBytes, Data([0x1F, 0x20, 0x03, 0xD5]))

        let patched = try GuardedPatchApplier.apply(records, to: image)
        let patchedImage = BinaryImage(data: patched.data)
        let reResolved = try resolver.resolve(in: patchedImage)
        XCTAssertEqual(reResolved.count, 1)
        XCTAssertEqual(reResolved[0].offset, records[0].offset)
        XCTAssertEqual(reResolved[0].originalBytes, records[0].originalBytes)
        XCTAssertEqual(reResolved[0].replacementBytes, records[0].replacementBytes)

        let reApplied = try GuardedPatchApplier.apply(reResolved, to: patchedImage)
        XCTAssertEqual(reApplied.data, patched.data)
    }

    func testFailsClosedWhenAnchorMissing() {
        var words = makeValidSequenceWords()
        words[2] = 0x7100_0D1F // cmp w8, #0x3 instead of #0x2
        let image = buildSyntheticMachO(textWords: words)
        XCTAssertThrowsError(try KernelHybridPosixSpawnResolver().resolve(in: image))
    }

    func testFailsClosedWhenAmbiguousDuplicateExists() {
        let seq = makeValidSequenceWords()
        let image = buildSyntheticMachO(textWords: seq + seq)
        XCTAssertThrowsError(try KernelHybridPosixSpawnResolver().resolve(in: image)) { err in
            guard case PatchfinderError.ambiguousCandidate = err else {
                XCTFail("Expected ambiguousCandidate, got \(err)")
                return
            }
        }
    }

    func testResolvesUniquelyOnReal22H390Kernelcache() throws {
        guard FileManager.default.fileExists(atPath: Self.real22H390KernelPath) else {
            throw XCTSkip("Private 22H390 kernelcache not available")
        }
        let image = try BinaryImage(contentsOf: URL(fileURLWithPath: Self.real22H390KernelPath))
        let records = try KernelHybridPosixSpawnResolver().resolve(in: image)
        XCTAssertEqual(records.count, 1)
        XCTAssertEqual(records[0].offset, 0x0131_0060)
        XCTAssertEqual(records[0].originalBytes, Data([0x48, 0x01, 0x00, 0x54]))
        XCTAssertEqual(records[0].replacementBytes, Data([0x1F, 0x20, 0x03, 0xD5]))
    }
}
