import Foundation
import XCTest
@testable import Liter8Core

/// Synthetic coverage for the xnu-11417 / A12 shapes of the Valeria anchors.
///
/// The image is a two-segment Mach-O whose executable segment is mapped at a
/// virtual address far from its file offset, so a resolver that confuses the two
/// cannot pass. The data segment is non-executable, so the two whole-image
/// sweeps the cave derivation performs have to skip it.
final class KernelValeriaVariantTests: XCTestCase {
    private let execFileBase: UInt64 = 0x4000
    private let execVMBase: UInt64 = 0xFFFF_FFF0_0814_8000
    private let execFileSize: UInt64 = 0x4000
    private let dataFileBase: UInt64 = 0x8000
    private let dataVMBase: UInt64 = 0xFFFF_FFF0_1000_0000
    private let dataFileSize: UInt64 = 0x4000

    private var ownerCheck: UInt64 { execFileBase &+ 0x10 }
    private var directClear: UInt64 { execFileBase &+ 0x70 }
    /// The only zero run in this image long enough to hold the shim: 252 bytes
    /// between two non-zero guard words, strictly inside the segment. Every other
    /// gap is shorter than 2x the shim (or reaches the segment end).
    private var paddingGuardHead: UInt64 { execFileBase &+ 0x100 }
    private var paddingGuardTail: UInt64 { execFileBase &+ 0x200 }
    private var expectedCave: UInt64 { paddingGuardHead &+ 4 }

    // MARK: - Measured shapes

    /// 22H390 file 0x2d31090, 20 words. Masked fields are the relinked CBZ imm19,
    /// the relinked B imm26, the two PAC discriminator immediates and the
    /// authenticated-call modifier register.
    private let a12OwnerCheck: [UInt32] = [
        0xF940_6A68, 0xB400_0068, 0x1100_4C00, 0x1400_000E,
        0xF900_6A61, 0xF940_0030, 0xAA01_03F1, 0xF2F9_B431,
        0xDAC1_1A30, 0xF842_0E08, 0xAA10_03E9, 0xAA01_03E0,
        0xAA09_03F1, 0xF2E5_C951, 0xD73F_0911, 0x5280_0000,
        0xA90D_D27F, 0xA941_7BFD, 0xA8C2_4FF4, 0xD65F_0FFF,
    ]

    /// The same function before xnu-11417: no extra `mov x9,x16`, and the
    /// authenticated call routes its modifier through x16.
    private let legacyOwnerCheck: [UInt32] = [
        0xF940_6A68, 0xB400_0008, 0x1100_4C00, 0x1400_0000,
        0xF900_6A61, 0xF940_0030, 0xAA01_03F1, 0xF2E0_0011,
        0xDAC1_1A30, 0xF842_0E08, 0xAA01_03E0, 0xF2E0_0010,
        0xD73F_0910, 0x5280_0000, 0xA90D_D27F, 0xA941_7BFD,
        0xA8C2_4FF4, 0xD65F_0FFF,
    ]

    /// 22H390 file 0x2d31228, 24 words.
    private let a12DirectClear: [UInt32] = [
        0xD503_237F, 0xA9BE_4FF4, 0xA901_7BFD, 0x9100_43FD,
        0xAA00_03F3, 0xF940_6800, 0xB400_0140, 0xF940_0010,
        0xAA00_03F1, 0xF2F9_B431, 0xDAC1_1A30, 0xF842_8E08,
        0xAA10_03E9, 0xAA09_03F1, 0xF2E7_50F1, 0xD73F_0911,
        0x9103_4268, 0xF900_6A7F, 0xF900_051F, 0xF900_727F,
        0x5280_0000, 0xA941_7BFD, 0xA8C2_4FF4, 0xD65F_0FFF,
    ]

    // MARK: - Image construction

    private func virtualAddress(_ fileOffset: UInt64) -> UInt64 {
        if fileOffset >= dataFileBase {
            return dataVMBase + (fileOffset - dataFileBase)
        }
        return execVMBase + (fileOffset - execFileBase)
    }

    private func syntheticKernel(words: [UInt64: UInt32]) -> BinaryImage {
        var data = Data(count: Int(dataFileBase + dataFileSize))

        func store<T: FixedWidthInteger>(_ value: T, at offset: UInt64) {
            withUnsafeBytes(of: value.littleEndian) {
                data.replaceSubrange(Int(offset)..<Int(offset) + MemoryLayout<T>.size, with: $0)
            }
        }
        func storeSegment(
            name: String,
            commandOffset: UInt64,
            vmAddress: UInt64,
            fileOffset: UInt64,
            fileSize: UInt64,
            protection: UInt32
        ) {
            store(UInt32(0x19), at: commandOffset)
            store(UInt32(72), at: commandOffset + 4)
            var padded = Data(name.utf8)
            padded.append(Data(count: 16 - padded.count))
            data.replaceSubrange(Int(commandOffset) + 8..<Int(commandOffset) + 24, with: padded)
            store(vmAddress, at: commandOffset + 24)
            store(fileSize, at: commandOffset + 32)
            store(fileOffset, at: commandOffset + 40)
            store(fileSize, at: commandOffset + 48)
            store(protection, at: commandOffset + 56)
            store(protection, at: commandOffset + 60)
            store(UInt32(0), at: commandOffset + 64)
            store(UInt32(0), at: commandOffset + 68)
        }

        store(UInt32(0xFEED_FACF), at: 0)
        store(UInt32(0x0100_000C), at: 4)
        store(UInt32(2), at: 16)
        store(UInt32(144), at: 20)
        storeSegment(
            name: "__TEXT_EXEC",
            commandOffset: 32,
            vmAddress: execVMBase,
            fileOffset: execFileBase,
            fileSize: execFileSize,
            protection: 5
        )
        storeSegment(
            name: "__DATA_CONST",
            commandOffset: 104,
            vmAddress: dataVMBase,
            fileOffset: dataFileBase,
            fileSize: dataFileSize,
            protection: 1
        )

        for (offset, word) in words { store(word, at: offset) }
        return BinaryImage(data: data)
    }

    /// Both anchors plus executable padding, at the requested shapes.
    private func valeriaImage(
        ownerCheckShape: [UInt32]? = nil,
        extraOwnerCheckAt secondSite: UInt64? = nil,
        directClearShape: [UInt32]? = nil,
        mutate: ((inout [UInt64: UInt32]) -> Void)? = nil
    ) -> BinaryImage {
        var words: [UInt64: UInt32] = [:]
        for (index, word) in (ownerCheckShape ?? a12OwnerCheck).enumerated() {
            words[ownerCheck &+ UInt64(index * 4)] = word
        }
        if let secondSite {
            for (index, word) in (ownerCheckShape ?? a12OwnerCheck).enumerated() {
                words[secondSite &+ UInt64(index * 4)] = word
            }
        }
        for (index, word) in (directClearShape ?? a12DirectClear).enumerated() {
            words[directClear &+ UInt64(index * 4)] = word
        }
        // Alignment padding: non-zero on both sides so the run cannot be read as
        // a section or segment tail.
        words[paddingGuardHead] = 0xD503_201F             // nop
        words[paddingGuardTail] = 0xD503_201F             // nop
        mutate?(&words)
        return syntheticKernel(words: words)
    }

    private func resolved(_ image: BinaryImage) throws -> [PatchRecord] {
        try KernelValeriaResolver().resolve(in: image)
    }

    // MARK: - The landed anchors

    func testValeriaLandsFifteenRecordsFromTheA12Shapes() throws {
        let records = try resolved(valeriaImage())

        XCTAssertEqual(records.count, 15)
        XCTAssertEqual(
            records.first?.id,
            "kernel.valeria.class-command-registration.inactive-owner-check"
        )
        XCTAssertEqual(records.first?.offset, ownerCheck)
        XCTAssertEqual(records.dropFirst().map(\.id), (0..<14).map { "kernel.valeria.registration-shim.\($0)" })
        // The shim replaces the owner load with a direct branch to the derived cave.
        let patchedWord = try XCTUnwrap(records.first?.replacementWord)
        XCTAssertEqual(patchedWord & 0xFC00_0000, 0x9400_0000)
        XCTAssertTrue(records.dropFirst().allSatisfy { $0.originalBytes.allSatisfy { $0 == 0 } })
        XCTAssertEqual(records[1].offset, expectedCave)
    }

    /// Shim word 6 reads the owner's `IOService` state word. The emitted word is
    /// encoded from `KernelValeriaResolver.ownerStateWordOffset`, so this test
    /// compares the two and never a copied literal: re-deriving the constant is
    /// the only way to move the emitted load.
    func testValeriaShimReadsTheDerivedStateWord() throws {
        let records = try resolved(valeriaImage())
        let stateWord = try XCTUnwrap(records.first { $0.id == "kernel.valeria.registration-shim.6" })
        let instruction = try XCTUnwrap(stateWord.replacementWord)

        // ldr w9,[x8,#imm12] : size=10, opc=01, imm12, Rn=8, Rt=9
        XCTAssertEqual(instruction & 0xFFC0_0000, 0xB940_0000)
        XCTAssertEqual((instruction >> 5) & 0x1F, 8)
        XCTAssertEqual(instruction & 0x1F, 9)
        // imm12 is scaled by the access width; re-encode it here from the
        // constant so the emitted word and the derived value must agree.
        let expected = 0xB940_0000
            | ((KernelValeriaResolver.ownerStateWordOffset / 4) << 10)
            | (8 << 5)
            | 9
        XCTAssertEqual(instruction, expected)
        XCTAssertEqual(((instruction >> 10) & 0xFFF) * 4, KernelValeriaResolver.ownerStateWordOffset)

        // Separately: the 22H390 derivation table (§0.1/§0.2 of the slice
        // report) records `IOService::_state` at 0x48. A re-derivation on a new
        // build must change this expectation together with the constant.
        XCTAssertEqual(KernelValeriaResolver.ownerStateWordOffset, 0x48)
    }

    /// The direct-clear routine is the shim's call target; a branch there must
    /// actually reach it.
    func testValeriaShimCallsTheDirectClearRoutine() throws {
        let records = try resolved(valeriaImage())
        let call = try XCTUnwrap(records.first { $0.id == "kernel.valeria.registration-shim.9" })
        let instruction = try XCTUnwrap(call.replacementWord)
        let source = virtualAddress(call.offset)
        let target = try XCTUnwrap(ARM64.directBranchTarget(instruction: instruction, at: source))

        XCTAssertEqual(target, virtualAddress(directClear))
    }

    // MARK: - The 27 reservation path

    /// The same reviewed function tail the scoped Sandbox shim appends to.
    private let cavePredecessorTail: [UInt32] = [
        0xF940_07EF, 0xF82D_798F, 0x1400_0000, 0x9100_43FF, 0xD65F_03C0,
    ]

    /// 5-word tail plus the 33 words `KernelSandboxResolver` reserves, so the
    /// shim starts 0x98 bytes past the tail.
    private let reservationAfterTail: UInt64 = 0x98

    private var predecessorTail: UInt64 { execFileBase &+ 0x2000 }

    private func imageWithPredecessorTail(
        at tail: UInt64? = nil,
        mutate: ((inout [UInt64: UInt32]) -> Void)? = nil
    ) -> BinaryImage {
        let base = tail ?? predecessorTail
        return valeriaImage { words in
            for (index, word) in self.cavePredecessorTail.enumerated() {
                words[base &+ UInt64(index * 4)] = word
            }
            mutate?(&words)
        }
    }

    /// A healthy predecessor keeps the shim immediately after the reservation
    /// this plan shares with the scoped Sandbox shim.
    func testValeriaReclaimsTheReservationBehindThePredecessorTail() throws {
        let records = try resolved(imageWithPredecessorTail())

        XCTAssertEqual(records.count, 15)
        XCTAssertEqual(records.first?.offset, ownerCheck)
        XCTAssertEqual(records[1].offset, predecessorTail &+ reservationAfterTail)
        XCTAssertTrue(records.dropFirst().allSatisfy { $0.originalBytes.allSatisfy { $0 == 0 } })
    }

    /// A predecessor whose reservation is not zero-filled is refused. Relocating
    /// the shim to unrelated padding here would silently abandon the shared
    /// reservation the 27 plan depends on.
    func testValeriaRejectsANonZeroReservationBehindThePredecessorTail() throws {
        let image = imageWithPredecessorTail { words in
            words[self.predecessorTail &+ 0x80] = 0xD503_201F  // nop inside the reservation
        }
        XCTAssertThrowsError(try resolved(image)) { error in
            XCTAssertEqual(
                error as? PatchfinderError,
                .noCandidate("zero-filled Valeria cave after Sandbox reservation")
            )
        }
    }

    /// A predecessor whose reservation leaves the executable segment is refused
    /// for the same reason: the padding fallback is for an absent tail only.
    func testValeriaRejectsAReservationOutsideExecutableMemory() throws {
        // Tail at 0x7f40 puts the shim past the 0x8000 end of __TEXT_EXEC.
        let image = imageWithPredecessorTail(at: execFileBase &+ 0x3F40)
        XCTAssertThrowsError(try resolved(image)) { error in
            XCTAssertEqual(
                error as? PatchfinderError,
                .noCandidate("file-backed executable Valeria cave")
            )
        }
    }

    /// A conditional branch into the padding run disproves that it is
    /// unclaimed. Without the `anyConditionalTarget` sweep this image resolves.
    func testValeriaRejectsAConditionalBranchIntoThePaddingCave() throws {
        // b.eq paddingGuardHead+4 from the guard word itself: imm19 = 1.
        let branch: UInt32 = 0x5400_0000 | (1 << 5)
        let image = valeriaImage { words in
            words[self.paddingGuardHead] = branch
        }
        XCTAssertThrowsError(try resolved(image)) { error in
            XCTAssertEqual(
                error as? PatchfinderError,
                .noCandidate("unreferenced zero-filled executable padding for the Valeria shim")
            )
        }
    }

    // MARK: - Variant selection

    /// A 27-shaped site still resolves: the older shape is the first one tried.
    func testValeriaStillResolvesTheLegacyShape() throws {
        let records = try resolved(valeriaImage(ownerCheckShape: legacyOwnerCheck))
        XCTAssertEqual(records.first?.offset, ownerCheck)
        XCTAssertEqual(records.count, 15)
    }

    /// With a legacy site present the A12 shape is never consulted, so extra
    /// A12 copies cannot turn a resolved image into an ambiguity.
    func testValeriaDoesNotConsultTheA12ShapeWhenTheLegacyShapeResolves() throws {
        var words: [UInt64: UInt32] = [:]
        for (index, word) in a12OwnerCheck.enumerated() {
            words[execFileBase &+ 0x800 &+ UInt64(index * 4)] = word
            words[execFileBase &+ 0x900 &+ UInt64(index * 4)] = word
        }
        let image = valeriaImage(ownerCheckShape: legacyOwnerCheck) { mutated in
            for (offset, word) in words { mutated[offset] = word }
        }
        let records = try resolved(image)
        XCTAssertEqual(records.first?.offset, ownerCheck)
    }

    func testValeriaRejectsTwoLegacySitesInsteadOfFallingBackToTheA12Shape() throws {
        let image = valeriaImage(
            ownerCheckShape: legacyOwnerCheck,
            extraOwnerCheckAt: execFileBase &+ 0x800
        )
        XCTAssertThrowsError(try resolved(image)) { error in
            guard case .ambiguousCandidate(let name, let offsets) =
                (error as? PatchfinderError) ?? .invalidFixture("")
            else { return XCTFail("expected an ambiguous candidate, got \(error)") }
            XCTAssertEqual(name, "IOUSBDeviceInterface class-command callback owner check")
            XCTAssertEqual(offsets, [ownerCheck, execFileBase &+ 0x800])
        }
    }

    // MARK: - Negative cases, per anchor

    func testValeriaRejectsAMissingOwnerCheck() throws {
        let image = valeriaImage { words in
            for index in 0..<self.a12OwnerCheck.count {
                words[self.ownerCheck &+ UInt64(index * 4)] = 0
            }
        }
        XCTAssertThrowsError(try resolved(image)) { error in
            XCTAssertEqual(
                error as? PatchfinderError,
                .noCandidate("IOUSBDeviceInterface class-command callback owner check (A12)")
            )
        }
    }

    func testValeriaRejectsADuplicatedOwnerCheck() throws {
        let image = valeriaImage(extraOwnerCheckAt: execFileBase &+ 0x800)
        XCTAssertThrowsError(try resolved(image)) { error in
            guard case .ambiguousCandidate(let name, let offsets) =
                (error as? PatchfinderError) ?? .invalidFixture("")
            else { return XCTFail("expected an ambiguous candidate, got \(error)") }
            XCTAssertEqual(name, "IOUSBDeviceInterface class-command callback owner check (A12)")
            XCTAssertEqual(offsets, [ownerCheck, execFileBase &+ 0x800])
        }
    }

    /// The owner load is the semantic anchor. Retargeting it at the second
    /// action slot is a different operation, not this patch.
    func testValeriaRejectsAModifiedOwnerLoad() throws {
        let image = valeriaImage { words in
            // imm12 = 0x1B -> ldr x8,[x19,#0xd8]: the second action slot, not the owner.
            words[self.ownerCheck] = 0xF940_6A68 &+ (1 << 10)
        }
        XCTAssertThrowsError(try resolved(image)) { error in
            guard case .noCandidate = (error as? PatchfinderError) ?? .invalidFixture("") else {
                return XCTFail("expected no candidate, got \(error)")
            }
        }
    }

    func testValeriaRejectsAModifiedDirectClear() throws {
        let image = valeriaImage { words in
            // imm12 = 0x1B -> ldr x0,[x0,#0xd8]; the anchor load is 0xd0.
            words[self.directClear &+ 20] = 0xF940_6800 &+ (1 << 10)
        }
        XCTAssertThrowsError(try resolved(image)) { error in
            XCTAssertEqual(
                error as? PatchfinderError,
                .noCandidate("IOUSBDeviceInterface direct callback owner clear (A12)")
            )
        }
    }

    // MARK: - Applier idempotency

    /// Re-applying the emitted plan is a no-op: the replacements are exactly what
    /// a second pass observes, so no record reports a pre-image mismatch.
    func testValeriaPlanIsIdempotent() throws {
        let image = valeriaImage()
        let records = try resolved(image)

        let first = try GuardedPatchApplier.apply(records, to: image)
        XCTAssertTrue(first.dispositions.values.allSatisfy { $0 == .applied })

        let second = try GuardedPatchApplier.apply(records, to: BinaryImage(data: first.data))
        XCTAssertTrue(second.dispositions.values.allSatisfy { $0 == .alreadyApplied })
        XCTAssertEqual(second.data, first.data)
    }
}
