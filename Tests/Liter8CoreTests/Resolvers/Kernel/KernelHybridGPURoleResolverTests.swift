import XCTest
@testable import Liter8Core

final class KernelHybridGPURoleResolverTests: XCTestCase {
    // MARK: - Success

    func testResolvesAppliesAndReResolvesIdempotently() throws {
        let builder = SyntheticGPURoleKernel()
        let image = try builder.buildImage()
        let resolver = KernelHybridGPURoleResolver()

        let records = try resolver.resolve(in: image)
        XCTAssertEqual(records.map(\.id), [
            "kernel.hybrid-gpu-role.accept-compare",
            "kernel.hybrid-gpu-role.accept-branch",
        ])

        // cmp w24, #1 -> cmp w24, #7
        XCTAssertEqual(records[0].offset, builder.compareOffset)
        XCTAssertEqual(records[0].originalWord, 0x7100_071F)
        XCTAssertEqual(records[0].replacementWord, 0x7100_1F1F)

        // b.ne -> b.hi, imm19 preserved
        XCTAssertEqual(records[1].offset, builder.branchOffset)
        XCTAssertEqual(records[1].originalWord, builder.shippedBranchWord)
        // b.hi shares the same imm19; only condition bit 3 is set.
        XCTAssertEqual(records[1].replacementWord, (builder.shippedBranchWord & ~0xF) | 0x8)

        let applied = try GuardedPatchApplier.apply(records, to: image)
        XCTAssertEqual(applied.dispositions[records[0].id], .applied)
        XCTAssertEqual(applied.dispositions[records[1].id], .applied)

        // The EINVAL path and the deny boolean stay untouched.
        let patched = BinaryImage(data: applied.data)
        XCTAssertEqual(try patched.readUInt32(at: builder.einvalTarget), 0x5280_02D7)
        XCTAssertEqual(try patched.readUInt32(at: builder.denyTarget), 0x5280_0021)

        let reresolved = try resolver.resolve(in: patched)
        XCTAssertEqual(reresolved, records)
        let reapplied = try GuardedPatchApplier.apply(reresolved, to: patched)
        XCTAssertEqual(reapplied.data, applied.data)
        XCTAssertEqual(reapplied.dispositions[records[0].id], .alreadyApplied)
        XCTAssertEqual(reapplied.dispositions[records[1].id], .alreadyApplied)
    }


    // MARK: - Fail closed

    func testFailsClosedWhenAnchorMissing() throws {
        var builder = SyntheticGPURoleKernel()
        builder.omitAcceptTest = true
        XCTAssertThrowsError(try KernelHybridGPURoleResolver().resolve(in: builder.buildImage())) { error in
            guard case PatchfinderError.noCandidate = error else {
                return XCTFail("expected noCandidate, got \(error)")
            }
        }
    }

    func testFailsClosedOnDuplicatedAnchor() throws {
        var builder = SyntheticGPURoleKernel()
        builder.duplicateAcceptTest = true
        XCTAssertThrowsError(try KernelHybridGPURoleResolver().resolve(in: builder.buildImage())) { error in
            guard case PatchfinderError.noCandidate(let message) = error else {
                return XCTFail("expected noCandidate, got \(error)")
            }
            XCTAssertTrue(message.contains("2 setpriority GPU role accept tests"), message)
        }
    }

    func testFailsClosedOnModifiedPreImage() throws {
        // cmp w24, #2 replaced by cmp w24, #5: the anchor no longer describes
        // the deny branch, so nothing is emitted.
        var builder = SyntheticGPURoleKernel()
        builder.firstCompareImmediate = 5
        XCTAssertThrowsError(try KernelHybridGPURoleResolver().resolve(in: builder.buildImage())) { error in
            guard case PatchfinderError.noCandidate = error else {
                return XCTFail("expected noCandidate, got \(error)")
            }
        }

        // b.ne retargeted away from the EINVAL block.
        var retargeted = SyntheticGPURoleKernel()
        retargeted.branchToEinval = false
        XCTAssertThrowsError(try KernelHybridGPURoleResolver().resolve(in: retargeted.buildImage())) { error in
            guard case PatchfinderError.noCandidate = error else {
                return XCTFail("expected noCandidate, got \(error)")
            }
        }

        // Half-applied state: compare widened, branch still b.ne.
        let clean = try SyntheticGPURoleKernel().buildImage()
        let compareRecord = try KernelHybridGPURoleResolver().resolve(in: clean)[0]
        var half = clean.data
        half.replaceSubrange(
            Int(compareRecord.offset)..<(Int(compareRecord.offset) + 4),
            with: compareRecord.replacementBytes
        )
        XCTAssertThrowsError(try KernelHybridGPURoleResolver().resolve(in: BinaryImage(data: half))) { error in
            guard case PatchfinderError.noCandidate = error else {
                return XCTFail("expected noCandidate, got \(error)")
            }
        }
    }

    func testFailsClosedOutOfBoundsBranchTarget() throws {
        // b.ne with an imm19 that leaves the image: the target cannot hold
        // EINVAL, so the match is rejected rather than read out of bounds.
        var builder = SyntheticGPURoleKernel()
        builder.branchTargetOutOfBounds = true
        XCTAssertThrowsError(try KernelHybridGPURoleResolver().resolve(in: builder.buildImage())) { error in
            guard case PatchfinderError.noCandidate = error else {
                return XCTFail("expected noCandidate, got \(error)")
            }
        }
    }

    func testFailsClosedOnNonExecutableOnlyImage() throws {
        var builder = SyntheticGPURoleKernel()
        builder.textNotExecutable = true
        XCTAssertThrowsError(try KernelHybridGPURoleResolver().resolve(in: builder.buildImage())) { error in
            guard case PatchfinderError.missingAnchor = error else {
                return XCTFail("expected missingAnchor, got \(error)")
            }
        }
    }

    func testFailsClosedOnDamagedPreimageInApplier() throws {
        let builder = SyntheticGPURoleKernel()
        let image = try builder.buildImage()
        let records = try KernelHybridGPURoleResolver().resolve(in: image)

        var corrupted = image.data
        corrupted[Int(builder.compareOffset)] ^= 0x01
        XCTAssertThrowsError(try GuardedPatchApplier.apply(records, to: BinaryImage(data: corrupted))) { error in
            guard case PatchfinderError.preimageMismatch(let id, _, _, _) = error else {
                return XCTFail("expected preimageMismatch, got \(error)")
            }
            XCTAssertEqual(id, "kernel.hybrid-gpu-role.accept-compare")
        }
    }
}

// MARK: - Synthetic kernel

/// One `setpriority`-shaped GPU case: the accept test, its deny path, its
/// EINVAL path and the shared allow tail, in a thin Mach-O with one executable
/// `__TEXT_EXEC` segment.
private struct SyntheticGPURoleKernel {
    var omitAcceptTest = false
    var duplicateAcceptTest = false
    var firstCompareImmediate: UInt32 = 2
    var branchToEinval = true
    var branchTargetOutOfBounds = false
    var compareWidened = false
    var textNotExecutable = false

    /// Role register used by both compares (w24 in the device kernel).
    private let role: UInt32 = 24

    let acceptOffset: UInt64 = 0x4010
    let denyTarget: UInt64 = 0x4100
    let allowTail: UInt64 = 0x4104
    let einvalTarget: UInt64 = 0x4140

    var compareOffset: UInt64 { acceptOffset + 8 }
    var branchOffset: UInt64 { acceptOffset + 12 }

    /// b.ne from +0x0c to the EINVAL block.
    var shippedBranchWord: UInt32 {
        // Both offsets are 4-byte aligned and close together, so the imm19 fits.
        let words = Int64(bitPattern: einvalTarget) - Int64(bitPattern: branchOffset)
        return 0x5400_0000 | ((UInt32(truncatingIfNeeded: words / 4) & 0x7_FFFF) << 5) | 1
    }

    func buildImage() throws -> BinaryImage {
        var data = Data(count: 0x6000)

        // Shared tail: the deny path sets w1 = 1 and falls through; the allow
        // path branches here, skipping that `mov`.
        write(0x5280_0021, at: allowTail - 4, into: &data) // mov w1, #1
        write(0x5280_0001, at: allowTail, into: &data)     // mov w1, #0
        write(0xD65F_0FFF, at: allowTail + 4, into: &data) // retab

        // EINVAL path.
        write(0x5280_02D7, at: einvalTarget, into: &data) // mov w23, #0x16

        if !omitAcceptTest {
            try emitAcceptTest(at: acceptOffset, into: &data)
            if duplicateAcceptTest {
                try emitAcceptTest(at: 0x4200, into: &data)
            }
        }

        writeMachOHeader(into: &data)
        return BinaryImage(data: data)
    }

    private func emitAcceptTest(at start: UInt64, into data: inout Data) throws {
        // cmp w24, #2
        write(0x7100_0000 | (firstCompareImmediate << 10) | (role << 5) | 31, at: start, into: &data)
        // b.eq denyTarget
        write(try encodeConditionalBranch(condition: 0, from: start + 4, to: denyTarget), at: start + 4, into: &data)
        // cmp w24, #1 (or #7 when widened)
        write(0x7100_0000 | ((compareWidened ? 7 : 1) << 10) | (role << 5) | 31, at: start + 8, into: &data)
        // b.ne (or b.hi when widened) to EINVAL
        let target: UInt64 = branchToEinval ? einvalTarget : allowTail
        let condition: UInt32 = compareWidened ? 8 : 1
        var branch = try encodeConditionalBranch(condition: condition, from: start + 12, to: target)
        if branchTargetOutOfBounds {
            branch = 0x5400_0001 | (0x7_FFFF << 5) // b.ne far past the image end
        }
        write(branch, at: start + 12, into: &data)
        // mov w1, #0
        write(0x5280_0001, at: start + 16, into: &data)
        // b allowTail
        write(try encodeUnconditionalBranch(from: start + 20, to: allowTail), at: start + 20, into: &data)
    }

    // MARK: Encoding helpers

    private func encodeConditionalBranch(condition: UInt32, from: UInt64, to: UInt64) throws -> UInt32 {
        let delta = Int64(bitPattern: to) - Int64(bitPattern: from)
        let words = delta / 4
        guard delta.isMultiple(of: 4), words >= -(1 << 18), words < (1 << 18) else {
            throw PatchfinderError.invalidPatch(id: "synthetic", reason: "b.cond out of range")
        }
        return 0x5400_0000 | ((UInt32(truncatingIfNeeded: words) & 0x7_FFFF) << 5) | condition
    }

    private func encodeUnconditionalBranch(from: UInt64, to: UInt64) throws -> UInt32 {
        let delta = Int64(bitPattern: to) - Int64(bitPattern: from)
        let words = delta / 4
        guard delta.isMultiple(of: 4), words >= -(1 << 25), words < (1 << 25) else {
            throw PatchfinderError.invalidPatch(id: "synthetic", reason: "b out of range")
        }
        return 0x1400_0000 | (UInt32(truncatingIfNeeded: words) & 0x03FF_FFFF)
    }

    private func write(_ word: UInt32, at offset: UInt64, into data: inout Data) {
        var le = word.littleEndian
        let bytes = withUnsafeBytes(of: &le) { Data($0) }
        data.replaceSubrange(Int(offset)..<(Int(offset) + 4), with: bytes)
    }

    private func writeMachOHeader(into data: inout Data) {
        var cmd = Data()
        // LC_SEGMENT_64 __TEXT + __text covering the whole file.
        appendUInt32(0x19, to: &cmd)
        appendUInt32(72 + 80, to: &cmd)
        appendFixedString("__TEXT", count: 16, to: &cmd)
        appendUInt64(0xFFFF_FFF0_0700_4000, to: &cmd)
        appendUInt64(0x6000, to: &cmd)
        appendUInt64(0, to: &cmd)
        appendUInt64(0x6000, to: &cmd)
        appendUInt32(textNotExecutable ? 1 : 5, to: &cmd)
        appendUInt32(textNotExecutable ? 1 : 5, to: &cmd)
        appendUInt32(1, to: &cmd)
        appendUInt32(0, to: &cmd)

        appendFixedString("__text", count: 16, to: &cmd)
        appendFixedString("__TEXT", count: 16, to: &cmd)
        appendUInt64(0xFFFF_FFF0_0700_4000, to: &cmd)
        appendUInt64(0x6000, to: &cmd)
        appendUInt32(0, to: &cmd)
        appendUInt32(0, to: &cmd)
        appendUInt32(0, to: &cmd)
        appendUInt32(0, to: &cmd)
        appendUInt32(0x8000_0400, to: &cmd)
        appendUInt32(0, to: &cmd)
        appendUInt32(0, to: &cmd)
        appendUInt32(0, to: &cmd)

        var header = Data()
        appendUInt32(0xFEED_FACF, to: &header)
        appendUInt32(0x0100_000C, to: &header)
        appendUInt32(0, to: &header)
        appendUInt32(2, to: &header) // MH_EXECUTE
        appendUInt32(1, to: &header)
        appendUInt32(UInt32(cmd.count), to: &header)
        appendUInt32(0, to: &header)
        appendUInt32(0, to: &header)

        data.replaceSubrange(0..<header.count, with: header)
        data.replaceSubrange(header.count..<(header.count + cmd.count), with: cmd)
    }

    private func appendUInt32(_ value: UInt32, to data: inout Data) {
        var le = value.littleEndian
        withUnsafeBytes(of: &le) { data.append(contentsOf: $0) }
    }

    private func appendUInt64(_ value: UInt64, to data: inout Data) {
        var le = value.littleEndian
        withUnsafeBytes(of: &le) { data.append(contentsOf: $0) }
    }

    private func appendFixedString(_ string: String, count: Int, to data: inout Data) {
        var bytes = Data(string.utf8)
        if bytes.count < count {
            bytes.append(Data(count: count - bytes.count))
        }
        data.append(bytes.prefix(count))
    }
}
