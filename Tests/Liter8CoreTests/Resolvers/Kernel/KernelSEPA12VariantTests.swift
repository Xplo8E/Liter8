import Foundation
import XCTest
@testable import Liter8Core

/// Synthetic coverage for the three xnu-11417 / A12 SEP shapes.
///
/// The executable segment's virtual address deliberately differs from its file
/// offset, so a resolver that confused the two could not pass. Every case pins
/// the selection rule rather than a firmware address: the primary iOS 27 shape
/// wins when it is present, the variant is accepted only on a single exact
/// match, and a duplicate or a modified pre-image is a hard failure.
final class KernelSEPA12VariantTests: XCTestCase {
    private let execFileBase: UInt64 = 0x4000
    private let execVMBase: UInt64 = 0xFFFF_FFF0_0814_8000
    private let execFileSize: UInt64 = 0x8000

    private func syntheticKernel(words: [UInt64: UInt32]) throws -> BinaryImage {
        var data = Data(count: Int(execFileBase + execFileSize))

        func store<T: FixedWidthInteger>(_ value: T, at offset: UInt64) {
            withUnsafeBytes(of: value.littleEndian) {
                data.replaceSubrange(Int(offset)..<Int(offset) + MemoryLayout<T>.size, with: $0)
            }
        }
        store(UInt32(0xFEED_FACF), at: 0)
        store(UInt32(0x0100_000C), at: 4)                   // CPU_TYPE_ARM64
        store(UInt32(1), at: 16)                            // ncmds
        store(UInt32(72), at: 20)                           // sizeofcmds
        store(UInt32(0x19), at: 32)                         // LC_SEGMENT_64
        store(UInt32(72), at: 36)
        var name = Data("__TEXT_EXEC".utf8)
        name.append(Data(count: 16 - name.count))
        data.replaceSubrange(40..<56, with: name)
        store(execVMBase, at: 56)
        store(execFileSize, at: 64)                         // vmsize
        store(execFileBase, at: 72)                         // fileoff
        store(execFileSize, at: 80)                         // filesize
        store(UInt32(5), at: 88)                            // maxprot r-x
        store(UInt32(5), at: 92)                            // initprot r-x
        store(UInt32(0), at: 96)                            // nsects
        store(UInt32(0), at: 100)                           // flags

        for (offset, word) in words {
            store(word, at: offset)
        }
        return try BinaryImage(data: data)
    }

    /// Writes `values` at `offset`, then `overrides` on top of individual lanes.
    private func place(
        _ values: [UInt32],
        at offset: UInt64,
        overrides: [Int: UInt32] = [:]
    ) -> [UInt64: UInt32] {
        var words: [UInt64: UInt32] = [:]
        for (index, value) in values.enumerated() {
            words[offset + UInt64(index * 4)] = overrides[index] ?? value
        }
        return words
    }

    private func match(
        _ pattern: MaskedInstructionPattern,
        _ words: [UInt64: UInt32]
    ) throws -> UInt64 {
        let image = try syntheticKernel(words: words)
        return try pattern.uniqueMatch(in: image, layout: try MachOLayout(image: image))
    }

    // MARK: - AKSUserClient::externalMethod

    /// The 11417 prologue differs from the 27 shape only by its stack frame.
    func testExternalMethodA12ResolvesAtItsSingleSite() throws {
        let offset = try match(
            KernelAKSResolver.externalMethodA12,
            place(KernelAKSResolver.externalMethodA12.values, at: 0x4800)
        )
        XCTAssertEqual(offset, 0x4800)
    }

    /// Pre-image verification: one moved store kills the match. The primary 27
    /// shape stays unmatchable here too, so the resolver must report no
    /// candidate rather than reaching for a neighbouring word sequence.
    func testExternalMethodA12RejectsADifferentFrame() throws {
        var words = place(KernelAKSResolver.externalMethodA12.values, at: 0x4800)
        words[0x4804] = 0xD106_83FF // SUB SP,SP,#0x1a0, the 27 frame
        let image = try syntheticKernel(words: words)
        let layout = try MachOLayout(image: image)
        XCTAssertThrowsError(
            try KernelAKSResolver.externalMethodA12.uniqueMatch(in: image, layout: layout)
        ) { error in
            guard case PatchfinderError.noCandidate = error else {
                return XCTFail("expected noCandidate, got \(error)")
            }
        }
    }

    // MARK: - AppleSEPManager::_setPowerState (first gate)

    func testSetPowerAA12ResolvesAtItsSingleSite() throws {
        let offset = try match(
            KernelAKSResolver.setPowerA12,
            place(KernelAKSResolver.setPowerA12.values, at: 0x4900)
        )
        XCTAssertEqual(offset, 0x4900)
    }

    /// The gate word this plan NOPs is the CBZ at +0, so a variant that matched
    /// somewhere else would patch the wrong instruction.
    func testSetPowerAA12BindsTheBranchThatThePlanNops() throws {
        let words = place(KernelAKSResolver.setPowerA12.values, at: 0x4900)
        XCTAssertEqual(words[0x4900]! & 0xFF00_001F, 0xB400_0000)
    }

    // MARK: - AppleSEPManager::_notifyOSActiveGated

    func testNotifyActiveA12ResolvesAtItsSingleSite() throws {
        let offset = try match(
            KernelAKSResolver.notifyActiveA12,
            place(KernelAKSResolver.notifyActiveA12.values, at: 0x4A00)
        )
        XCTAssertEqual(offset, 0x4A00)
    }

    /// 11417 tests a byte flag bit where the 27 build compared a word field, so
    /// the recorded 27 tail must not be accepted as an alternative spelling.
    func testNotifyActiveA12DoesNotMatchTheA27Tail() throws {
        var words = place(KernelAKSResolver.notifyActiveA12.values, at: 0x4A00)
        words[0x4A14] = 0xB940_CA88 // LDR W8,[X20,#0xc8], the 27 read
        let image = try syntheticKernel(words: words)
        let layout = try MachOLayout(image: image)
        XCTAssertThrowsError(
            try KernelAKSResolver.notifyActiveA12.uniqueMatch(in: image, layout: layout)
        ) { error in
            guard case PatchfinderError.noCandidate = error else {
                return XCTFail("expected noCandidate, got \(error)")
            }
        }
    }

    // MARK: - Selection rule

    /// Two exact copies are ambiguous, never "the first one".
    func testDuplicateVariantIsAmbiguous() throws {
        var words = place(KernelAKSResolver.notifyActiveA12.values, at: 0x4A00)
        words.merge(place(KernelAKSResolver.notifyActiveA12.values, at: 0x4B00)) { current, _ in current }
        let image = try syntheticKernel(words: words)
        let layout = try MachOLayout(image: image)
        XCTAssertThrowsError(
            try KernelAKSResolver.notifyActiveA12.uniqueMatch(in: image, layout: layout)
        ) { error in
            guard case PatchfinderError.ambiguousCandidate = error else {
                return XCTFail("expected ambiguousCandidate, got \(error)")
            }
        }
    }

    /// Every variant is pinned to the word count the A12 build actually has, so
    /// a variant can never be a prefix of a different sequence.
    func testVariantWordCounts() {
        XCTAssertEqual(KernelAKSResolver.externalMethodA12.values.count, 12)
        XCTAssertEqual(KernelAKSResolver.setPowerA12.values.count, 9)
        XCTAssertEqual(KernelAKSResolver.notifyActiveA12.values.count, 7)
        // The 27 primaries stay shorter or differently shaped: the setPowerState
        // gate gained a CMP+B.NE pair and the notifyOSActive gate lost both.
        XCTAssertEqual(KernelAKSResolver.setPowerA.values.count, 8)
        XCTAssertEqual(KernelAKSResolver.notifyActive.values.count, 8)
    }
}
