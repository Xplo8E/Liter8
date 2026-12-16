import Foundation
import XCTest
@testable import Liter8Core

/// Synthetic-image coverage for the T8020 PPL loaded-trust-cache resolver.
///
/// Both the XNU 13432 (`t8020-loaded-trust-cache-v1`) and XNU 11417 / 22H390
/// (`t8020-loaded-trust-cache-xnu11417-v1`) caller guards are exercised on a
/// two-segment Mach-O whose executable virtual base differs from its file
/// offset, so any file-offset vs. virtual-address conflation fails.
final class KernelPPLTrustCacheResolverTests: XCTestCase {
    private let execFileBase: UInt64 = 0x4000
    private let execVMBase: UInt64 = 0xFFFF_FFF0_0814_8000
    private let execFileSize: UInt64 = 0x4000
    private let dataFileBase: UInt64 = 0x8000
    private let dataVMBase: UInt64 = 0xFFFF_FFF0_1000_0000
    private let dataFileSize: UInt64 = 0x4000

    private let fingerprint22H390 = "xnu-11417.140.69.706.66~1/RELEASE_ARM64_T8020"
    private let fingerprint24A435 = "xnu-13432.2.10~2/RELEASE_ARM64_T8030"

    private let v1Variant = ResolverVariantProfile(
        signature: "t8020-loaded-trust-cache-v1",
        payload: "loaded-trust-cache-true-v1"
    )
    private let xnu11417Variant = ResolverVariantProfile(
        signature: "t8020-loaded-trust-cache-xnu11417-v1",
        payload: "loaded-trust-cache-true-v1"
    )

    private var defaultHelperOffset: UInt64 { execFileBase + 0x100 }
    private var defaultCallerOffset: UInt64 { execFileBase + 0x400 }

    /// Exact 27-word helper signature (`cset w0, eq` sits at index 17).
    private let helperWords: [UInt32] = [
        0xD503_237F, 0xD100_C3FF, 0xA902_7BFD, 0x9100_83FD,
        0x9000_0008, 0x9100_0108, 0xF940_0108, 0xF81F_83A8,
        0x3DC0_0000, 0x3D80_03E0, 0xB940_1008, 0xB900_13E8,
        0x9100_03E1, 0x5280_0040, 0xD280_0002, 0x9400_0000,
        0x7100_001F, 0x1A9F_17E0,
        0xF85F_83A8, 0x9000_0009, 0x9100_0129, 0xF940_0129,
        0xEB08_013F, 0x5400_0081, 0xA942_7BFD, 0x9100_C3FF, 0xD65F_0FFF,
    ]

    private let expectedOriginalWord: UInt32 = 0x1A9F_17E0 // cset w0, eq

    // MARK: - Synthetic Mach-O builders

    private func virtualAddress(_ fileOffset: UInt64) -> UInt64 {
        if fileOffset >= dataFileBase {
            return dataVMBase + (fileOffset - dataFileBase)
        }
        return execVMBase + (fileOffset - execFileBase)
    }

    private func syntheticKernel(
        words: [UInt64: UInt32] = [:],
        fingerprint: String? = nil
    ) -> BinaryImage {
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
            store(UInt32(0x19), at: commandOffset)          // LC_SEGMENT_64
            store(UInt32(72), at: commandOffset + 4)        // cmdsize
            var padded = Data(name.utf8)
            padded.append(Data(count: 16 - padded.count))
            data.replaceSubrange(Int(commandOffset) + 8..<Int(commandOffset) + 24, with: padded)
            store(vmAddress, at: commandOffset + 24)
            store(fileSize, at: commandOffset + 32)         // vmsize
            store(fileOffset, at: commandOffset + 40)
            store(fileSize, at: commandOffset + 48)
            store(protection, at: commandOffset + 56)       // maxprot
            store(protection, at: commandOffset + 60)       // initprot
            store(UInt32(0), at: commandOffset + 64)        // nsects
            store(UInt32(0), at: commandOffset + 68)        // flags
        }

        store(UInt32(0xFEED_FACF), at: 0)
        store(UInt32(0x0100_000C), at: 4)                   // CPU_TYPE_ARM64
        store(UInt32(2), at: 16)                            // ncmds
        store(UInt32(144), at: 20)                          // sizeofcmds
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

        for (offset, word) in words {
            store(word, at: offset)
        }
        if let fingerprint {
            var encoded = Data(fingerprint.utf8)
            encoded.append(0)
            let start = Int(dataFileBase + 0x100)
            data.replaceSubrange(start..<(start + encoded.count), with: encoded)
        }
        return BinaryImage(data: data)
    }

    private func compareBranch(
        from: UInt64,
        to: UInt64,
        register: UInt32 = 0,
        wide: Bool = false,
        zero: Bool = true
    ) -> UInt32? {
        let delta = Int64(bitPattern: virtualAddress(to)) - Int64(bitPattern: virtualAddress(from))
        guard delta.isMultiple(of: 4) else { return nil }
        let words = delta / 4
        guard words >= -(1 << 18), words < (1 << 18) else { return nil }
        var instruction: UInt32 = 0x3400_0000
        if wide { instruction |= 0x8000_0000 }
        if !zero { instruction |= 0x0100_0000 }
        instruction |= (UInt32(truncatingIfNeeded: words) & 0x7_FFFF) << 5
        return instruction | register
    }

    private func plantHelper(at offset: UInt64, into words: inout [UInt64: UInt32]) {
        for (index, word) in helperWords.enumerated() {
            words[offset + UInt64(index * 4)] = word
        }
    }

    private func plantV1Caller(
        at offset: UInt64,
        target: UInt64,
        tbzWord: UInt32 = 0x3600_0060,
        movTrustLevelWord: UInt32 = 0x5280_0128,
        tailBranchWord: UInt32? = nil,
        into words: inout [UInt64: UInt32]
    ) throws {
        words[offset] = try XCTUnwrap(ARM64.encodeDirectBranch(
            link: true,
            instructionOffset: virtualAddress(offset),
            target: virtualAddress(target)
        ))
        words[offset + 4] = tbzWord
        words[offset + 8] = movTrustLevelWord
        if let tailBranchWord {
            words[offset + 12] = tailBranchWord
        } else {
            words[offset + 12] = try XCTUnwrap(ARM64.encodeDirectBranch(
                link: false,
                instructionOffset: virtualAddress(offset + 12),
                target: virtualAddress(offset + 0x40)
            ))
        }
    }

    private func plantXnu11417Caller(
        at offset: UInt64,
        target: UInt64,
        cbzTarget: UInt64? = nil,
        cbzWord: UInt32? = nil,
        movTrustLevelWord: UInt32 = 0x5280_0108,
        storeWord: UInt32 = 0xB900_13E8, // str w8, [sp, #0x10]
        into words: inout [UInt64: UInt32]
    ) throws {
        words[offset] = try XCTUnwrap(ARM64.encodeDirectBranch(
            link: true,
            instructionOffset: virtualAddress(offset),
            target: virtualAddress(target)
        ))
        if let cbzWord {
            words[offset + 4] = cbzWord
        } else {
            let targetOffset = cbzTarget ?? (offset + 0x20)
            words[offset + 4] = try XCTUnwrap(compareBranch(
                from: offset + 4,
                to: targetOffset,
                register: 0
            ))
        }
        words[offset + 8] = movTrustLevelWord
        words[offset + 12] = storeWord
    }

    private func v1Image(
        helperOffset: UInt64? = nil,
        callerOffset: UInt64? = nil,
        extraHelperOffset: UInt64? = nil,
        extraCallerOffset: UInt64? = nil,
        tbzWord: UInt32 = 0x3600_0060,
        movTrustLevelWord: UInt32 = 0x5280_0128,
        tailBranchWord: UInt32? = nil,
        includeHelper: Bool = true,
        includeCaller: Bool = true,
        fingerprint: String? = nil,
        mutate: ((inout [UInt64: UInt32]) throws -> Void)? = nil
    ) throws -> BinaryImage {
        let helper = helperOffset ?? defaultHelperOffset
        let caller = callerOffset ?? defaultCallerOffset
        var words: [UInt64: UInt32] = [:]

        if includeHelper {
            plantHelper(at: helper, into: &words)
        }
        if let extraHelperOffset {
            plantHelper(at: extraHelperOffset, into: &words)
        }
        if includeCaller {
            try plantV1Caller(
                at: caller,
                target: helper,
                tbzWord: tbzWord,
                movTrustLevelWord: movTrustLevelWord,
                tailBranchWord: tailBranchWord,
                into: &words
            )
        }
        if let extraCallerOffset {
            try plantV1Caller(at: extraCallerOffset, target: helper, into: &words)
        }
        try mutate?(&words)
        return syntheticKernel(words: words, fingerprint: fingerprint)
    }

    private func xnu11417Image(
        helperOffset: UInt64? = nil,
        callerOffset: UInt64? = nil,
        extraHelperOffset: UInt64? = nil,
        extraCallerOffset: UInt64? = nil,
        cbzTarget: UInt64? = nil,
        cbzWord: UInt32? = nil,
        movTrustLevelWord: UInt32 = 0x5280_0108,
        storeWord: UInt32 = 0xB900_13E8,
        includeHelper: Bool = true,
        includeCaller: Bool = true,
        fingerprint: String? = "xnu-11417.140.69.706.66~1/RELEASE_ARM64_T8020",
        mutate: ((inout [UInt64: UInt32]) throws -> Void)? = nil
    ) throws -> BinaryImage {
        let helper = helperOffset ?? defaultHelperOffset
        let caller = callerOffset ?? defaultCallerOffset
        var words: [UInt64: UInt32] = [:]

        if includeHelper {
            plantHelper(at: helper, into: &words)
        }
        if let extraHelperOffset {
            plantHelper(at: extraHelperOffset, into: &words)
        }
        if includeCaller {
            try plantXnu11417Caller(
                at: caller,
                target: helper,
                cbzTarget: cbzTarget,
                cbzWord: cbzWord,
                movTrustLevelWord: movTrustLevelWord,
                storeWord: storeWord,
                into: &words
            )
        }
        if let extraCallerOffset {
            try plantXnu11417Caller(at: extraCallerOffset, target: helper, into: &words)
        }
        try mutate?(&words)
        return syntheticKernel(words: words, fingerprint: fingerprint)
    }

    // MARK: - Assertion helpers

    private func assertSingleRecord(
        _ records: [PatchRecord],
        helperOffset: UInt64,
        file: StaticString = #filePath,
        line: UInt = #line
    ) throws -> PatchRecord {
        XCTAssertEqual(records.count, 1, file: file, line: line)
        let record = try XCTUnwrap(records.first, file: file, line: line)
        XCTAssertEqual(record.id, "kernel.ppl.loaded-trust-cache-result", file: file, line: line)
        XCTAssertEqual(record.component, "kernelcache", file: file, line: line)
        XCTAssertEqual(record.offset, helperOffset + 17 * 4, file: file, line: line)
        XCTAssertEqual(record.originalWord, expectedOriginalWord, file: file, line: line)
        XCTAssertEqual(record.replacementWord, ARM64.movW0One, file: file, line: line)
        return record
    }

    private func assertApplierIdempotentAndFailClosed(
        records: [PatchRecord],
        on image: BinaryImage,
        file: StaticString = #filePath,
        line: UInt = #line
    ) throws {
        let record = try XCTUnwrap(records.first, file: file, line: line)
        let first = try GuardedPatchApplier.apply(records, to: image)
        XCTAssertEqual(
            first.dispositions,
            ["kernel.ppl.loaded-trust-cache-result": .applied],
            file: file,
            line: line
        )
        let patched = BinaryImage(data: first.data)
        XCTAssertEqual(try patched.readUInt32(at: record.offset), ARM64.movW0One, file: file, line: line)

        let second = try GuardedPatchApplier.apply(records, to: patched)
        XCTAssertEqual(
            second.dispositions,
            ["kernel.ppl.loaded-trust-cache-result": .alreadyApplied],
            file: file,
            line: line
        )
        XCTAssertEqual(second.data, first.data, file: file, line: line)

        var corruptedData = image.data
        let patchRange = Int(record.offset)..<(Int(record.offset) + 4)
        withUnsafeBytes(of: ARM64.nop.littleEndian) {
            corruptedData.replaceSubrange(patchRange, with: $0)
        }
        XCTAssertThrowsError(
            try GuardedPatchApplier.apply(records, to: BinaryImage(data: corruptedData)),
            file: file,
            line: line
        ) { error in
            guard case let PatchfinderError.preimageMismatch(id, offset, expected, found) = error else {
                return XCTFail("expected preimageMismatch, got \(error)", file: file, line: line)
            }
            XCTAssertEqual(id, "kernel.ppl.loaded-trust-cache-result", file: file, line: line)
            XCTAssertEqual(offset, record.offset, file: file, line: line)
            XCTAssertEqual(expected, record.originalBytes, file: file, line: line)
            XCTAssertEqual(
                found.withUnsafeBytes { UInt32(littleEndian: $0.loadUnaligned(as: UInt32.self)) },
                ARM64.nop,
                file: file,
                line: line
            )
        }
    }

    private func assertNoCandidate<T>(
        _ expression: @autoclosure () throws -> T,
        file: StaticString = #filePath,
        line: UInt = #line
    ) {
        XCTAssertThrowsError(try expression(), file: file, line: line) { error in
            guard case PatchfinderError.noCandidate = error else {
                return XCTFail("expected noCandidate, got \(error)", file: file, line: line)
            }
        }
    }

    private func assertCallerRejected<T>(
        _ expression: @autoclosure () throws -> T,
        file: StaticString = #filePath,
        line: UInt = #line
    ) {
        XCTAssertThrowsError(try expression(), file: file, line: line) { error in
            guard let patchError = error as? PatchfinderError else {
                return XCTFail("expected PatchfinderError, got \(error)", file: file, line: line)
            }
            switch patchError {
            case .noCandidate, .invalidPatch:
                break
            case let .ambiguousCandidate(_, offsets) where offsets.isEmpty:
                break
            default:
                XCTFail("expected caller rejection error, got \(patchError)", file: file, line: line)
            }
        }
    }

    private func assertAmbiguousCandidate<T>(
        _ expression: @autoclosure () throws -> T,
        expectedOffsets: [UInt64],
        file: StaticString = #filePath,
        line: UInt = #line
    ) {
        XCTAssertThrowsError(try expression(), file: file, line: line) { error in
            guard case let PatchfinderError.ambiguousCandidate(_, offsets) = error else {
                return XCTFail("expected ambiguousCandidate, got \(error)", file: file, line: line)
            }
            XCTAssertEqual(offsets, expectedOffsets, file: file, line: line)
        }
    }

    private func assertUnsupportedProfile<T>(
        _ expression: @autoclosure () throws -> T,
        expectedProfile: String,
        file: StaticString = #filePath,
        line: UInt = #line
    ) {
        XCTAssertThrowsError(try expression(), file: file, line: line) { error in
            guard case let PatchfinderError.unsupportedFirmwareProfile(resolver, profile, _) = error else {
                return XCTFail("expected unsupportedFirmwareProfile, got \(error)", file: file, line: line)
            }
            XCTAssertEqual(resolver, KernelPPLTrustCacheResolver.name, file: file, line: line)
            XCTAssertEqual(profile, expectedProfile, file: file, line: line)
        }
    }

    // MARK: - Positive resolution

    func testXnu11417ResolvesViaPublicResolveAndRequiredRecords() throws {
        let image = try xnu11417Image()
        let resolved = try KernelPPLTrustCacheResolver().resolve(in: image)
        _ = try assertSingleRecord(resolved, helperOffset: defaultHelperOffset)

        let required = try KernelPPLTrustCacheResolver.requiredRecords(in: image)
        XCTAssertEqual(required, resolved)
    }

    func testXnu11417AcceptsArbitraryStackImmediateAndHelperAfterCaller() throws {
        let caller = execFileBase + 0x100
        let helper = execFileBase + 0x300
        let image = try xnu11417Image(
            helperOffset: helper,
            callerOffset: caller,
            cbzTarget: caller + 0x14,
            storeWord: 0xB900_3FE8 // str w8, [sp, #0x3c]
        )
        let records = try KernelPPLTrustCacheResolver().resolve(in: image)
        _ = try assertSingleRecord(records, helperOffset: helper)
    }

    func testXnu13432VariantResolvesViaVariantAPI() throws {
        let image = try v1Image()
        let records = try KernelPPLTrustCacheResolver().resolve(in: image, variant: v1Variant)
        _ = try assertSingleRecord(records, helperOffset: defaultHelperOffset)
    }

    // MARK: - Applier idempotency and pre-image guard

    func testXnu11417GuardedPatchApplierIsIdempotentAndFailsClosed() throws {
        let image = try xnu11417Image()
        let records = try KernelPPLTrustCacheResolver().resolve(in: image)
        _ = try assertSingleRecord(records, helperOffset: defaultHelperOffset)
        try assertApplierIdempotentAndFailClosed(records: records, on: image)
    }

    func testXnu13432GuardedPatchApplierIsIdempotentAndFailsClosed() throws {
        let image = try v1Image()
        let records = try KernelPPLTrustCacheResolver().resolve(in: image, variant: v1Variant)
        _ = try assertSingleRecord(records, helperOffset: defaultHelperOffset)
        try assertApplierIdempotentAndFailClosed(records: records, on: image)
    }

    // MARK: - Cross-variant isolation

    func testXnu11417RejectsV1Caller() throws {
        let image = try v1Image(fingerprint: fingerprint22H390)
        assertCallerRejected(try KernelPPLTrustCacheResolver().resolve(in: image))
        assertCallerRejected(try KernelPPLTrustCacheResolver().resolve(in: image, variant: xnu11417Variant))
    }

    func testV1RejectsXnu11417Caller() throws {
        let image = try xnu11417Image(fingerprint: nil)
        assertCallerRejected(try KernelPPLTrustCacheResolver().resolve(in: image, variant: v1Variant))
    }

    // MARK: - Helper negative tests

    func testMissingHelperThrowsNoCandidateForBothVariants() throws {
        let xnu11417Missing = try xnu11417Image(includeHelper: false)
        XCTAssertThrowsError(try KernelPPLTrustCacheResolver().resolve(in: xnu11417Missing)) { error in
            guard case PatchfinderError.noCandidate = error else {
                return XCTFail("expected noCandidate, got \(error)")
            }
        }

        let xnu11417Mutated = try xnu11417Image { words in
            words[self.defaultHelperOffset + 16 * 4] = ARM64.nop
        }
        XCTAssertThrowsError(try KernelPPLTrustCacheResolver().resolve(in: xnu11417Mutated)) { error in
            guard case PatchfinderError.noCandidate = error else {
                return XCTFail("expected noCandidate, got \(error)")
            }
        }

        let v1Missing = try v1Image(includeHelper: false)
        XCTAssertThrowsError(
            try KernelPPLTrustCacheResolver().resolve(in: v1Missing, variant: v1Variant)
        ) { error in
            guard case PatchfinderError.noCandidate = error else {
                return XCTFail("expected noCandidate, got \(error)")
            }
        }
    }

    func testDuplicateHelperThrowsAmbiguousCandidateForBothVariants() throws {
        let secondHelper = execFileBase + 0x200
        let xnu11417Dup = try xnu11417Image(extraHelperOffset: secondHelper)
        assertAmbiguousCandidate(
            try KernelPPLTrustCacheResolver().resolve(in: xnu11417Dup),
            expectedOffsets: [defaultHelperOffset, secondHelper]
        )

        let v1Dup = try v1Image(extraHelperOffset: secondHelper)
        assertAmbiguousCandidate(
            try KernelPPLTrustCacheResolver().resolve(in: v1Dup, variant: v1Variant),
            expectedOffsets: [defaultHelperOffset, secondHelper]
        )
    }

    func testHelperPatternInNonExecutableSegmentIsIgnored() throws {
        let image = try xnu11417Image { words in
            self.plantHelper(at: self.dataFileBase + 0x200, into: &words)
        }
        let records = try KernelPPLTrustCacheResolver().resolve(in: image)
        _ = try assertSingleRecord(records, helperOffset: defaultHelperOffset)
    }

    // MARK: - Caller negative tests

    func testMissingCallerIsRejectedForBothVariants() throws {
        let xnu11417NoCaller = try xnu11417Image(includeCaller: false)
        assertNoCandidate(try KernelPPLTrustCacheResolver().resolve(in: xnu11417NoCaller))

        let v1NoCaller = try v1Image(includeCaller: false)
        assertCallerRejected(try KernelPPLTrustCacheResolver().resolve(in: v1NoCaller, variant: v1Variant))
    }

    func testDuplicateMatchingCallerThrowsAmbiguousCandidateForBothVariants() throws {
        let secondCaller = execFileBase + 0x500
        let xnu11417Dup = try xnu11417Image(extraCallerOffset: secondCaller)
        assertAmbiguousCandidate(
            try KernelPPLTrustCacheResolver().resolve(in: xnu11417Dup),
            expectedOffsets: [defaultCallerOffset, secondCaller]
        )

        let v1Dup = try v1Image(extraCallerOffset: secondCaller)
        assertAmbiguousCandidate(
            try KernelPPLTrustCacheResolver().resolve(in: v1Dup, variant: v1Variant),
            expectedOffsets: [defaultCallerOffset, secondCaller]
        )
    }

    func testXnu11417RejectsSecondUnmatchingDirectBLCaller() throws {
        let secondCaller = execFileBase + 0x500
        let withNopTail = try xnu11417Image { words in
            words[secondCaller] = try XCTUnwrap(ARM64.encodeDirectBranch(
                link: true,
                instructionOffset: self.virtualAddress(secondCaller),
                target: self.virtualAddress(self.defaultHelperOffset)
            ))
            words[secondCaller + 4] = ARM64.nop
            words[secondCaller + 8] = ARM64.nop
            words[secondCaller + 12] = ARM64.nop
        }
        assertAmbiguousCandidate(
            try KernelPPLTrustCacheResolver().resolve(in: withNopTail),
            expectedOffsets: [defaultCallerOffset, secondCaller]
        )

        let withV1Tail = try xnu11417Image { words in
            try self.plantV1Caller(
                at: secondCaller,
                target: self.defaultHelperOffset,
                into: &words
            )
        }
        assertAmbiguousCandidate(
            try KernelPPLTrustCacheResolver().resolve(in: withV1Tail),
            expectedOffsets: [defaultCallerOffset, secondCaller]
        )
    }

    func testXnu11417RejectsWrongTrustLevelImmediate() throws {
        for wrongMov in [UInt32(0x5280_0128), UInt32(0x5280_00E8)] { // mov w8, #9 / #7
            let image = try xnu11417Image(movTrustLevelWord: wrongMov)
            assertCallerRejected(try KernelPPLTrustCacheResolver().resolve(in: image))
        }
    }

    func testV1RejectsWrongTrustLevelAndWrongTbzOrTailBranch() throws {
        let wrongMov = try v1Image(movTrustLevelWord: 0x5280_0108) // mov w8, #8
        assertCallerRejected(try KernelPPLTrustCacheResolver().resolve(in: wrongMov, variant: v1Variant))

        let shortTbz = try v1Image(tbzWord: 0x3600_0040) // tbz w0, #0, +0x8
        assertCallerRejected(try KernelPPLTrustCacheResolver().resolve(in: shortTbz, variant: v1Variant))

        let missingTail = try v1Image(tailBranchWord: ARM64.nop)
        assertCallerRejected(try KernelPPLTrustCacheResolver().resolve(in: missingTail, variant: v1Variant))
    }

    func testXnu11417RejectsZeroTooShortAndBackwardCBZ() throws {
        let cbzOffset = defaultCallerOffset + 4
        let zeroCBZ = try XCTUnwrap(compareBranch(from: cbzOffset, to: cbzOffset, register: 0))
        let tooShortCBZ = try XCTUnwrap(compareBranch(from: cbzOffset, to: defaultCallerOffset + 12, register: 0))
        let backwardCBZ = try XCTUnwrap(compareBranch(from: cbzOffset, to: defaultCallerOffset - 4, register: 0))

        for badCBZ in [zeroCBZ, tooShortCBZ, backwardCBZ] {
            let image = try xnu11417Image(cbzWord: badCBZ)
            assertCallerRejected(try KernelPPLTrustCacheResolver().resolve(in: image))
        }
    }

    func testXnu11417RejectsCBZTargetOutsideExecutableRange() throws {
        // Control: cbz w0, +0x10 from 0x7FE4 targets 0x7FF4, inside __TEXT_EXEC.
        let control = try xnu11417Image(
            callerOffset: execFileBase + execFileSize - 32,
            cbzWord: 0x3400_0080
        )
        let records = try KernelPPLTrustCacheResolver().resolve(in: control)
        _ = try assertSingleRecord(records, helperOffset: defaultHelperOffset)

        // cbz w0, +0x0c from 0x7FF4 targets 0x8000 == __TEXT_EXEC.upperBound (exclusive end).
        let atBoundary = try xnu11417Image(
            callerOffset: execFileBase + execFileSize - 16,
            cbzWord: 0x3400_0060
        )
        assertNoCandidate(try KernelPPLTrustCacheResolver().resolve(in: atBoundary))

        // Same displacement +0x10 from 0x7FF4 targets 0x8004, past __TEXT_EXEC.upperBound.
        let escaped = try xnu11417Image(
            callerOffset: execFileBase + execFileSize - 16,
            cbzWord: 0x3400_0080
        )
        assertNoCandidate(try KernelPPLTrustCacheResolver().resolve(in: escaped))
    }

    func testXnu11417RejectsWrongCBZRegisterWidthAndSense() throws {
        let cbzOffset = defaultCallerOffset + 4
        let target = defaultCallerOffset + 0x20
        let wrongReg = try XCTUnwrap(compareBranch(from: cbzOffset, to: target, register: 1))
        let wideReg = try XCTUnwrap(compareBranch(from: cbzOffset, to: target, register: 0, wide: true))
        let invertedSense = try XCTUnwrap(compareBranch(from: cbzOffset, to: target, register: 0, zero: false))

        for badCBZ in [wrongReg, wideReg, invertedSense] {
            let image = try xnu11417Image(cbzWord: badCBZ)
            assertCallerRejected(try KernelPPLTrustCacheResolver().resolve(in: image))
        }
    }

    func testXnu11417RejectsNonStackOrWrongStoreAtOffset12() throws {
        let nonStackBase = try xnu11417Image(storeWord: 0xB900_1008) // str w8, [x0, #0x10]
        assertCallerRejected(try KernelPPLTrustCacheResolver().resolve(in: nonStackBase))

        let wrongSourceReg = try xnu11417Image(storeWord: 0xB900_13E9) // str w9, [sp, #0x10]
        assertCallerRejected(try KernelPPLTrustCacheResolver().resolve(in: wrongSourceReg))

        let nonStore = try xnu11417Image(storeWord: ARM64.nop)
        assertCallerRejected(try KernelPPLTrustCacheResolver().resolve(in: nonStore))
    }

    // MARK: - Profile / variant gating

    func testUnidentifiedKernelIsRefusedByResolveAndSkippedByRequiredRecords() throws {
        let image = try xnu11417Image(fingerprint: nil)
        assertUnsupportedProfile(
            try KernelPPLTrustCacheResolver().resolve(in: image),
            expectedProfile: "unidentified"
        )
        XCTAssertEqual(try KernelPPLTrustCacheResolver.requiredRecords(in: image), [])
    }

    func testNonOptedInProfile24A435IsRefusedByResolveAndSkippedByRequiredRecords() throws {
        for image in try [v1Image(fingerprint: fingerprint24A435), xnu11417Image(fingerprint: fingerprint24A435)] {
            assertUnsupportedProfile(
                try KernelPPLTrustCacheResolver().resolve(in: image),
                expectedProfile: "ios27-24A435-n104ap"
            )
            XCTAssertEqual(try KernelPPLTrustCacheResolver.requiredRecords(in: image), [])
        }
    }

    func testUnsupportedVariantsThrowUnsupportedFirmwareProfile() throws {
        let image = try xnu11417Image(fingerprint: nil)

        assertUnsupportedProfile(
            try KernelPPLTrustCacheResolver().resolve(
                in: image,
                variant: ResolverVariantProfile(
                    signature: "unknown-signature",
                    payload: "loaded-trust-cache-true-v1"
                ),
                profileID: "custom-profile"
            ),
            expectedProfile: "custom-profile"
        )

        for signature in [v1Variant.signature, xnu11417Variant.signature] {
            assertUnsupportedProfile(
                try KernelPPLTrustCacheResolver().resolve(
                    in: image,
                    variant: ResolverVariantProfile(
                        signature: signature,
                        payload: "unknown-payload"
                    )
                ),
                expectedProfile: "synthetic"
            )
            assertUnsupportedProfile(
                try KernelPPLTrustCacheResolver().resolve(
                    in: image,
                    variant: ResolverVariantProfile(
                        signature: signature,
                        payload: "loaded-trust-cache-true-v1",
                        support: .pendingResearch
                    )
                ),
                expectedProfile: "synthetic"
            )
        }
    }
}
