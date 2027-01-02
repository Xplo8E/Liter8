import Capstone
import Foundation
import XCTest
@testable import Liter8Core

final class KernelHybridAKSPassthroughResolverTests: XCTestCase {
    // MARK: - Positive & Idempotency Tests

    func testResolvesAppliesAndReResolvesIdempotentlyOnA12FilesetKernel() throws {
        var builder = SyntheticHybridAKSKernel()
        builder.useA12Prologue = true
        builder.useFilesetContainer = true
        builder.zeroRunWords = 496 // matches 22H390's 0xe45840..0xe46000 run
        let image = try builder.buildImage()
        let resolver = KernelHybridAKSPassthroughResolver()

        let records = try resolver.resolve(in: image)
        XCTAssertEqual(records.count, 156)

        let branchRecord = try XCTUnwrap(records.first)
        let shimRecords = Array(records.dropFirst())
        XCTAssertEqual(branchRecord.id, "kernel.aks.sep.hybrid-passthrough.branch")
        XCTAssertEqual(branchRecord.offset, builder.externalMethodOffset + 4)
        XCTAssertEqual(branchRecord.originalWord, 0xD106_43FF) // SUB SP, SP, #0x190
        XCTAssertEqual(shimRecords.count, 155)

        // Tail-allocated inside com.apple.kernel __TEXT_EXEC (skipping __PPLTEXT).
        let expectedCave = builder.kernelZeroRunStart + (builder.zeroRunWords - 155) * 4
        XCTAssertEqual(shimRecords.first?.offset, expectedCave)
        XCTAssertEqual(shimRecords.last?.offset, expectedCave + 154 * 4)
        XCTAssertEqual(shimRecords.map(\.id), (0..<155).map { "kernel.aks.sep.hybrid-passthrough.shim.\($0)" })
        XCTAssertTrue(shimRecords.allSatisfy { $0.originalWord == 0 })

        // Distinct non-overlapping offsets; externalMethod+0 (PACIBSP) untouched.
        XCTAssertEqual(Set(records.map(\.offset)).count, 156)
        XCTAssertFalse(records.contains { $0.offset == builder.externalMethodOffset })

        // Disjoint from head-allocated Valeria cave in the same zero run.
        let valeriaHead = builder.kernelZeroRunStart..<(builder.kernelZeroRunStart + 14 * 4)
        XCTAssertTrue(shimRecords.allSatisfy { !valeriaHead.contains($0.offset) })

        // Hook branch at externalMethod+4 lands directly on cave.
        let layout = try MachOLayout(image: image)
        let branchVA = try XCTUnwrap(layout.virtualAddress(forFileOffset: branchRecord.offset))
        let caveVA = try XCTUnwrap(ARM64.directBranchTarget(
            instruction: try XCTUnwrap(branchRecord.replacementWord),
            at: branchVA
        ))
        XCTAssertEqual(layout.fileOffset(forVirtualAddress: caveVA), expectedCave)

        // Apply cleanly via GuardedPatchApplier.
        let applied = try GuardedPatchApplier.apply(records, to: image)
        XCTAssertEqual(applied.dispositions[branchRecord.id], .applied)
        XCTAssertEqual(applied.dispositions["kernel.aks.sep.hybrid-passthrough.shim.0"], .applied)
        XCTAssertEqual(applied.dispositions["kernel.aks.sep.hybrid-passthrough.shim.154"], .applied)

        // Entry PACIBSP at +0 stays intact.
        let patchedImage = BinaryImage(data: applied.data)
        XCTAssertEqual(try patchedImage.readUInt32(at: builder.externalMethodOffset), ARM64.pacibsp)

        // Verify Capstone disassembly + exact bit-level handle-predicate encodings.
        try verifyDisassemblyAndPredicateEncodings(
            in: patchedImage,
            cave: expectedCave,
            expectedDisplaced: 0xD106_43FF,
            expectedResumeOffset: builder.externalMethodOffset + 8,
            layout: layout
        )

        // Re-resolving and re-applying on the patched image is strictly idempotent.
        let reresolved = try resolver.resolve(in: patchedImage)
        XCTAssertEqual(reresolved, records)
        let reapplied = try GuardedPatchApplier.apply(reresolved, to: patchedImage)
        XCTAssertEqual(reapplied.data, applied.data)
        XCTAssertEqual(reapplied.dispositions[branchRecord.id], .alreadyApplied)
        XCTAssertTrue(
            reresolved
                .filter { $0.originalBytes != $0.replacementBytes }
                .allSatisfy { reapplied.dispositions[$0.id] == .alreadyApplied }
        )
    }

    func testResolvesAndAppliesIdempotentlyOn27PrologueShape() throws {
        var builder = SyntheticHybridAKSKernel()
        builder.useA12Prologue = false
        builder.useFilesetContainer = false
        let image = try builder.buildImage()
        let resolver = KernelHybridAKSPassthroughResolver()

        let records = try resolver.resolve(in: image)
        XCTAssertEqual(records.count, 156)
        XCTAssertEqual(records[0].originalWord, 0xD106_83FF) // SUB SP, SP, #0x1a0
        XCTAssertEqual(records[1 + 123].replacementWord, 0xD106_83FF) // displaced at [123]

        let applied = try GuardedPatchApplier.apply(records, to: image)
        let patchedImage = BinaryImage(data: applied.data)
        let reresolved = try resolver.resolve(in: patchedImage)
        XCTAssertEqual(reresolved, records)
    }

    // MARK: - Handle Predicate & Dispatch Execution Verification

    func testHandlePredicateAndDispatchSemanticsInEmulatedShim() throws {
        var builder = SyntheticHybridAKSKernel()
        builder.useA12Prologue = true
        builder.useFilesetContainer = true
        let image = try builder.buildImage()
        let records = try KernelHybridAKSPassthroughResolver().resolve(in: image)
        let applied = try GuardedPatchApplier.apply(records, to: image)
        let patchedImage = BinaryImage(data: applied.data)
        let layout = try MachOLayout(image: patchedImage)

        let emulator = HybridAKSShimEmulator(
            image: patchedImage,
            layout: layout,
            externalMethodOffset: builder.externalMethodOffset
        )

        // Expected 120-byte SEPOS unlocked/disabled DER payload.
        let expectedDER = Data(KernelAKSSelector7PassthroughResolver.unlockedDisabledStateDER)
        XCTAssertEqual(expectedDER.count, 120)

        // 1. Selectors 17 (0x11) and 35 (0x23): implicit handle 0 (scalarInputCount == 0).
        for selector: UInt32 in [17, 35] {
            let outcome = try emulator.runDeviceStateCall(
                selector: selector,
                scalarInput: nil,
                outCapacity: 0x1000
            )
            XCTAssertEqual(outcome, .interceptedDER(size: 120, payload: expectedDER), "sel \(selector) count=0")
        }

        // 2. Selectors 17 & 35 handle predicate boundary values:
        //    Intercepted: handle == 0, handle == -3 (session_keybag_handle), or canonical int32 <= -10 (-10, -501, Int32.min).
        let interceptedHandles: [(label: String, raw: UInt64)] = [
            ("0", 0),
            ("-3", UInt64(bitPattern: Int64(-3))),
            ("-10", UInt64(bitPattern: Int64(-10))),
            ("-501", UInt64(bitPattern: Int64(-501))),
            ("Int32.min", UInt64(bitPattern: Int64(Int32.min))),
        ]
        //    Passthrough to hardware SEPOS: -9..-4, -2, -1 sentinels, > 0 (l8sepbag), non-canonical 64-bit.
        let passthroughHandles: [(label: String, raw: UInt64)] = [
            ("-9", UInt64(bitPattern: Int64(-9))),
            ("-6", UInt64(bitPattern: Int64(-6))),
            ("-4", UInt64(bitPattern: Int64(-4))),
            ("-2", UInt64(bitPattern: Int64(-2))),
            ("-1", UInt64(bitPattern: Int64(-1))),
            ("1", 1),
            ("Int32.max", UInt64(Int32.max)),
            ("zero-extended -3", 0x0000_0000_FFFF_FFFD),
            ("zero-extended -501", 0x0000_0000_FFFF_FE0B),
            ("upper-bits-set low-zero", 0x0000_0001_0000_0000),
            ("non-canonical positive", 0xFFFF_FFFF_0000_0001),
        ]

        for selector: UInt32 in [17, 35] {
            for item in interceptedHandles {
                let outcome = try emulator.runDeviceStateCall(
                    selector: selector,
                    scalarInput: [item.raw],
                    outCapacity: 120
                )
                XCTAssertEqual(
                    outcome,
                    .interceptedDER(size: 120, payload: expectedDER),
                    "sel \(selector) handle \(item.label)"
                )
            }
            for item in passthroughHandles {
                let outcome = try emulator.runDeviceStateCall(
                    selector: selector,
                    scalarInput: [item.raw],
                    outCapacity: 0x1000
                )
                XCTAssertEqual(outcome, .passthrough, "sel \(selector) handle \(item.label)")
            }
        }

        // 3. Selector 7 (aks_get_lock_state): exact same handle predicate -> 0x04000006.
        for item in interceptedHandles {
            let outcome = try emulator.runLockStateCall(scalarInput: [item.raw])
            XCTAssertEqual(outcome, .interceptedScalar(0x0400_0006), "sel 7 handle \(item.label)")
        }
        for item in passthroughHandles {
            let outcome = try emulator.runLockStateCall(scalarInput: [item.raw])
            XCTAssertEqual(outcome, .passthrough, "sel 7 handle \(item.label)")
        }
        // Selector 7 with scalarInputCount == 0 passes through.
        XCTAssertEqual(try emulator.runLockStateCall(scalarInput: []), .passthrough)

        // 4. Other selectors and malformed output buffers pass through safely.
        XCTAssertEqual(try emulator.runDeviceStateCall(selector: 0, scalarInput: [0], outCapacity: 0x1000), .passthrough)
        XCTAssertEqual(try emulator.runDeviceStateCall(selector: 8, scalarInput: [0], outCapacity: 0x1000), .passthrough)
        XCTAssertEqual(try emulator.runDeviceStateCall(selector: 17, scalarInput: [0], outCapacity: 119), .passthrough)
        XCTAssertEqual(
            try emulator.runDeviceStateCall(selector: 17, scalarInput: [0], outCapacity: 0x1000, hasDescriptor: true),
            .passthrough
        )
        XCTAssertEqual(
            try emulator.runDeviceStateCall(selector: 17, scalarInput: [0], outCapacity: 0x1000, nullOutputPointer: true),
            .passthrough
        )
        XCTAssertEqual(try emulator.runLockStateCall(scalarInput: [0], scalarOutputCount: 0), .passthrough)
        XCTAssertEqual(try emulator.runLockStateCall(scalarInput: [0], nullOutputPointer: true), .passthrough)
        XCTAssertEqual(try emulator.runNullArgumentsCall(selector: 17), .passthrough)
        XCTAssertEqual(try emulator.runNullArgumentsCall(selector: 7), .passthrough)
        // 5. Zero-trailing-scalar 24B156 -> 22H390 arity normalization (strictly fail-closed on non-zero flags).
        let clampCases: [(selector: UInt32, newCount: Int, oldCount: UInt32)] = [
            (2, 7, 6),    // __create_bag
            (5, 5, 4),    // __aks_set_system_with_passcode
            (9, 4, 3),    // _aks_unlock_device*
            (12, 4, 3),   // __aks_unlock_bag (4 -> 3)
            (12, 5, 3),   // __aks_unlock_bag (5 -> 3)
            (18, 4, 3),   // __aks_recover_with_escrow_bag
            (42, 5, 4),   // __aks_verify_password
            (57, 2, 1),   // __aks_remote_peer_get_state
            (58, 2, 1),   // __aks_remote_peer_drop
            (70, 4, 3),   // _aks_se_recover*
            (72, 4, 3),   // __aks_se_get_reset_token_for_memento_secret
            (105, 4, 3),  // __aks_change_secret_epilogue
            (110, 3, 2),  // __aks_backup_enable_volume
            (124, 2, 1),  // __AKSIdentityChangePasscode
            (126, 7, 6),  // __transfer_primary_identity
        ]
        for item in clampCases {
            var zeros = [UInt64](repeating: 0x1234, count: item.newCount)
            for idx in Int(item.oldCount)..<item.newCount {
                zeros[idx] = 0
            }
            let clamped = try emulator.runScalarClampCall(selector: item.selector, scalarInput: zeros)
            XCTAssertEqual(clamped, item.oldCount, "sel \(item.selector) count \(item.newCount) -> \(item.oldCount)")

            // Non-zero trailing scalar(s) MUST fail closed (leave count untouched).
            for idx in Int(item.oldCount)..<item.newCount {
                var nonZero = zeros
                nonZero[idx] = 1
                let untouched = try emulator.runScalarClampCall(selector: item.selector, scalarInput: nonZero)
                XCTAssertEqual(untouched, UInt32(item.newCount), "sel \(item.selector) nonzero[\(idx)]")
            }

            // Already-legacy count or wrong count must stay untouched.
            let legacy = try emulator.runScalarClampCall(
                selector: item.selector,
                scalarInput: [UInt64](repeating: 0x42, count: Int(item.oldCount))
            )
            XCTAssertEqual(legacy, item.oldCount, "sel \(item.selector) legacy count")
            let oversizedCount = (item.selector == 12) ? 6 : (item.newCount + 1)
            let wrong = try emulator.runScalarClampCall(
                selector: item.selector,
                scalarInput: [UInt64](repeating: 0, count: oversizedCount)
            )
            XCTAssertEqual(wrong, UInt32(oversizedCount), "sel \(item.selector) oversized count")
        }
        // Unlisted selector (e.g. 10 = aks_wrap_key) with zero trailing scalar must stay untouched.
        XCTAssertEqual(try emulator.runScalarClampCall(selector: 10, scalarInput: [1, 2, 0]), 3)
        // Null arguments or null scalarInput pass through safely.
        XCTAssertEqual(try emulator.runNullArgumentsCall(selector: 2), .passthrough)
        XCTAssertEqual(try emulator.runNullScalarInputClampCall(selector: 12, count: 5), 5)
    }

    // MARK: - Negative / Fail-Closed Tests

    func testFailsClosedOnMissingOrAmbiguousAnchor() throws {
        let resolver = KernelHybridAKSPassthroughResolver()

        var missing = SyntheticHybridAKSKernel()
        missing.includeExternalMethod = false
        XCTAssertThrowsError(try resolver.resolve(in: try missing.buildImage())) { error in
            guard case PatchfinderError.noCandidate = error else {
                return XCTFail("expected noCandidate, got \(error)")
            }
        }

        var duplicate = SyntheticHybridAKSKernel()
        duplicate.duplicateExternalMethod = true
        XCTAssertThrowsError(try resolver.resolve(in: try duplicate.buildImage())) { error in
            guard case PatchfinderError.ambiguousCandidate = error else {
                return XCTFail("expected ambiguousCandidate, got \(error)")
            }
        }

        var missingPacibsp = SyntheticHybridAKSKernel()
        missingPacibsp.replaceEntryWithNop = true
        XCTAssertThrowsError(try resolver.resolve(in: try missingPacibsp.buildImage())) { error in
            guard case PatchfinderError.noCandidate = error else {
                return XCTFail("expected noCandidate, got \(error)")
            }
        }
    }

    func testFailsClosedOnInsufficientOrInvalidOrClaimedCave() throws {
        let resolver = KernelHybridAKSPassthroughResolver()

        // minimumWords is 155 * 2 = 310; 309 must fail closed.
        var tooSmall = SyntheticHybridAKSKernel()
        tooSmall.zeroRunWords = 309
        XCTAssertThrowsError(try resolver.resolve(in: try tooSmall.buildImage())) { error in
            guard case PatchfinderError.noCandidate = error else {
                return XCTFail("expected noCandidate, got \(error)")
            }
        }

        // Only a __PPLTEXT zero run available must fail closed (never place EL1 shim in __PPLTEXT).
        var pplOnly = SyntheticHybridAKSKernel()
        pplOnly.useFilesetContainer = true
        pplOnly.zeroRunWords = 0
        pplOnly.pplZeroRunWords = 400
        XCTAssertThrowsError(try resolver.resolve(in: try pplOnly.buildImage())) { error in
            guard case PatchfinderError.noCandidate = error else {
                return XCTFail("expected noCandidate, got \(error)")
            }
        }

        // Zero run reaching segment end (segment tail) must fail closed.
        var segmentTailOnly = SyntheticHybridAKSKernel()
        segmentTailOnly.zeroRunWords = 0
        segmentTailOnly.tailZeroRunWords = 400
        XCTAssertThrowsError(try resolver.resolve(in: try segmentTailOnly.buildImage())) { error in
            guard case PatchfinderError.noCandidate = error else {
                return XCTFail("expected noCandidate, got \(error)")
            }
        }

        // Claimed by direct B, conditional B.EQ, or chained pointer must fail closed.
        for claimMode in [SyntheticHybridAKSKernel.CaveClaim.directBranch, .conditionalBranch, .chainedPointer] {
            var claimed = SyntheticHybridAKSKernel()
            claimed.claimCave = claimMode
            XCTAssertThrowsError(try resolver.resolve(in: try claimed.buildImage())) { error in
                guard case PatchfinderError.noCandidate = error else {
                    return XCTFail("expected noCandidate for \(claimMode), got \(error)")
                }
            }
        }

        // Cave outside ±128 MiB VA branch range must fail closed.
        var outOfRange = SyntheticHybridAKSKernel()
        outOfRange.useFilesetContainer = false
        outOfRange.farExternalMethodSeparation = true
        XCTAssertThrowsError(try resolver.resolve(in: try outOfRange.buildImage())) { error in
            guard case PatchfinderError.noCandidate = error else {
                return XCTFail("expected noCandidate for out-of-range cave, got \(error)")
            }
        }
    }

    func testFailsClosedOnModifiedPreimageAndCorruptedOrDifferentAppliedShim() throws {
        let builder = SyntheticHybridAKSKernel()
        let image = try builder.buildImage()
        let resolver = KernelHybridAKSPassthroughResolver()
        let records = try resolver.resolve(in: image)

        // Modified pre-image at externalMethod+4 must fail GuardedPatchApplier.
        var modifiedBranchSite = image.data
        modifiedBranchSite[Int(builder.externalMethodOffset + 4)] ^= 0x01
        XCTAssertThrowsError(
            try GuardedPatchApplier.apply(records, to: BinaryImage(data: modifiedBranchSite))
        ) { error in
            guard case let PatchfinderError.preimageMismatch(id, _, _, _) = error else {
                return XCTFail("expected preimageMismatch, got \(error)")
            }
            XCTAssertEqual(id, "kernel.aks.sep.hybrid-passthrough.branch")
        }

        // Modified pre-image inside zero cave must fail GuardedPatchApplier.
        var modifiedCave = image.data
        let expectedCave = builder.kernelZeroRunStart + (builder.zeroRunWords - 155) * 4
        modifiedCave[Int(expectedCave + 16 * 4)] = 0xAA
        XCTAssertThrowsError(
            try GuardedPatchApplier.apply(records, to: BinaryImage(data: modifiedCave))
        ) { error in
            guard case let PatchfinderError.preimageMismatch(id, _, _, _) = error else {
                return XCTFail("expected preimageMismatch, got \(error)")
            }
            XCTAssertEqual(id, "kernel.aks.sep.hybrid-passthrough.shim.16")
        }

        // Corrupted already-applied shim word must fail re-resolution.
        var corruptedShim = try GuardedPatchApplier.apply(records, to: image).data
        corruptedShim[Int(expectedCave + 18 * 4)] ^= 0xFF
        XCTAssertThrowsError(try resolver.resolve(in: BinaryImage(data: corruptedShim))) { error in
            guard case PatchfinderError.noCandidate = error else {
                return XCTFail("expected noCandidate, got \(error)")
            }
        }

        // Image already patched by KernelAKSSelector7PassthroughResolver must fail closed.
        let selector7Records = try KernelAKSSelector7PassthroughResolver().resolve(in: image)
        let selector7Applied = try GuardedPatchApplier.apply(selector7Records, to: image)
        XCTAssertThrowsError(
            try resolver.resolve(in: BinaryImage(data: selector7Applied.data))
        ) { error in
            guard case PatchfinderError.noCandidate = error else {
                return XCTFail("expected noCandidate, got \(error)")
            }
        }
    }

    // MARK: - Disassembly & Bit-Accurate Assertions

    private func verifyDisassemblyAndPredicateEncodings(
        in image: BinaryImage,
        cave: UInt64,
        expectedDisplaced: UInt32,
        expectedResumeOffset: UInt64,
        layout: MachOLayout
    ) throws {
        // Bit-accurate handle predicate check on sel17_35 [14..21] and sel7 [45..52].
        // [14]: CBZ X10, sel17CheckOut(22) -> delta = +8
        XCTAssertEqual(try image.readUInt32(at: cave + 14 * 4), 0xB400_010A)
        // [15]: SXTW X11, W10
        XCTAssertEqual(try image.readUInt32(at: cave + 15 * 4), 0x9340_7D4B)
        // [16]: CMP X10, X11
        XCTAssertEqual(try image.readUInt32(at: cave + 16 * 4), 0xEB0B_015F)
        // [17]: B.NE passthrough(123) -> delta = +106 (0x6A)
        XCTAssertEqual(try image.readUInt32(at: cave + 17 * 4), 0x5400_0D41)
        // [18]: CMN X10, #3
        XCTAssertEqual(try image.readUInt32(at: cave + 18 * 4), 0xB100_0D5F)
        // [19]: B.EQ sel17CheckOut(22) -> delta = +3
        XCTAssertEqual(try image.readUInt32(at: cave + 19 * 4), 0x5400_0060)
        // [20]: CMN X10, #9
        XCTAssertEqual(try image.readUInt32(at: cave + 20 * 4), 0xB100_255F)
        // [21]: B.GE passthrough(123) -> delta = +102 (0x66)
        XCTAssertEqual(try image.readUInt32(at: cave + 21 * 4), 0x5400_0CCA)

        // [31]: ADR X10, derBlob(125) -> byte delta = +0x178
        XCTAssertEqual(try image.readUInt32(at: cave + 31 * 4), 0x1000_0BCA)

        // [45]: CBZ X10, sel7Out(53) -> delta = +8
        XCTAssertEqual(try image.readUInt32(at: cave + 45 * 4), 0xB400_010A)
        // [46]: SXTW X11, W10
        XCTAssertEqual(try image.readUInt32(at: cave + 46 * 4), 0x9340_7D4B)
        // [47]: CMP X10, X11
        XCTAssertEqual(try image.readUInt32(at: cave + 47 * 4), 0xEB0B_015F)
        // [48]: B.NE passthrough(123) -> delta = +75 (0x4B)
        XCTAssertEqual(try image.readUInt32(at: cave + 48 * 4), 0x5400_0961)
        // [49]: CMN X10, #3
        XCTAssertEqual(try image.readUInt32(at: cave + 49 * 4), 0xB100_0D5F)
        // [50]: B.EQ sel7Out(53) -> delta = +3
        XCTAssertEqual(try image.readUInt32(at: cave + 50 * 4), 0x5400_0060)
        // [51]: CMN X10, #9
        XCTAssertEqual(try image.readUInt32(at: cave + 51 * 4), 0xB100_255F)
        // [52]: B.GE passthrough(123) -> delta = +71 (0x47)
        XCTAssertEqual(try image.readUInt32(at: cave + 52 * 4), 0x5400_08EA)

        // [123..124]: displaced prologue and B externalMethod+8.
        XCTAssertEqual(try image.readUInt32(at: cave + 123 * 4), expectedDisplaced)
        let returnBranch = try image.readUInt32(at: cave + 124 * 4)
        let returnSourceVA = try XCTUnwrap(layout.virtualAddress(forFileOffset: cave + 124 * 4))
        let returnTargetVA = try XCTUnwrap(ARM64.directBranchTarget(instruction: returnBranch, at: returnSourceVA))
        XCTAssertEqual(layout.fileOffset(forVirtualAddress: returnTargetVA), expectedResumeOffset)

        // Disassemble all 125 code words via Capstone.
        let disasm = try ARM64Disassembler()
        let insns = try disasm.instructions(in: image, offset: cave, count: 125 * 4)
        XCTAssertEqual(insns.count, 125)
        XCTAssertEqual(insns[0].mnemonic, "cmp")
        XCTAssertEqual(insns[5].mnemonic, "b.ne")
        XCTAssertEqual(insns[15].mnemonic, "sxtw")
        XCTAssertEqual(insns[16].mnemonic, "cmp")
        XCTAssertEqual(insns[17].mnemonic, "b.ne")
        XCTAssertEqual(insns[18].mnemonic, "cmn")
        XCTAssertEqual(insns[19].mnemonic, "b.eq")
        XCTAssertEqual(insns[20].mnemonic, "cmn")
        XCTAssertEqual(insns[21].mnemonic, "b.ge")
        XCTAssertEqual(insns[31].mnemonic, "adr")
        XCTAssertEqual(insns[37].mnemonic, "retab")
        XCTAssertEqual(insns[46].mnemonic, "sxtw")
        XCTAssertEqual(insns[49].mnemonic, "cmn")
        XCTAssertEqual(insns[50].mnemonic, "b.eq")
        XCTAssertEqual(insns[51].mnemonic, "cmn")
        XCTAssertEqual(insns[52].mnemonic, "b.ge")
        XCTAssertEqual(insns[62].mnemonic, "retab")
        XCTAssertEqual(insns[63].mnemonic, "cbz")
        XCTAssertEqual(insns[103].mnemonic, "cmp")
        XCTAssertEqual(insns[116].mnemonic, "add")
        XCTAssertEqual(insns[120].mnemonic, "ldr")
        XCTAssertEqual(insns[122].mnemonic, "str")
        XCTAssertEqual(insns[123].mnemonic, "sub")
        XCTAssertEqual(insns[124].mnemonic, "b")
    }
}

// MARK: - Synthetic Mach-O Builder

private struct SyntheticHybridAKSKernel {
    enum CaveClaim {
        case none
        case directBranch
        case conditionalBranch
        case chainedPointer
    }

    var useA12Prologue = true
    var useFilesetContainer = true
    var includeExternalMethod = true
    var duplicateExternalMethod = false
    var replaceEntryWithNop = false
    var zeroRunWords: UInt64 = 320
    var pplZeroRunWords: UInt64 = 300
    var tailZeroRunWords: UInt64 = 0
    var claimCave: CaveClaim = .none
    var farExternalMethodSeparation = false

    var baseVA: UInt64 { 0xFFFF_FFF0_0700_0000 }
    var kernelTextExecOffset: UInt64 { 0x4000 }
    var kernelTextExecSize: UInt64 { 0x4000 }
    var pplTextOffset: UInt64 { 0x8000 }
    var pplTextSize: UInt64 { 0x1000 }
    var kextTextExecOffset: UInt64 {
        farExternalMethodSeparation ? 0x0900_0000 : 0x9000
    }
    var kextTextExecSize: UInt64 { 0x2000 }
    var dataOffset: UInt64 { kextTextExecOffset + kextTextExecSize }
    var dataSize: UInt64 { 0x1000 }
    var kernelZeroRunStart: UInt64 { kernelTextExecOffset + 0x400 }
    var externalMethodOffset: UInt64 { kextTextExecOffset + 0x200 }

    private static let externalMethod27: [UInt32] = [
        0xD503_237F, 0xD106_83FF, 0xA914_6FFC, 0xA915_67FA,
        0xA916_5FF8, 0xA917_57F6, 0xA918_4FF4, 0xA919_7BFD,
        0x9106_43FD, 0xAA02_03F5, 0xAA01_03F4, 0xAA00_03F6,
    ]
    private static let externalMethodA12: [UInt32] = [
        0xD503_237F, 0xD106_43FF, 0xA913_6FFC, 0xA914_67FA,
        0xA915_5FF8, 0xA916_57F6, 0xA917_4FF4, 0xA918_7BFD,
        0x9106_03FD, 0xAA02_03F5, 0xAA01_03F4, 0xAA00_03F6,
    ]

    func buildImage() throws -> BinaryImage {
        let totalSize = dataOffset + dataSize
        var data = Data(count: Int(totalSize))

        func store<T: FixedWidthInteger>(_ value: T, at offset: UInt64) {
            withUnsafeBytes(of: value.littleEndian) { raw in
                data.replaceSubrange(Int(offset)..<(Int(offset) + MemoryLayout<T>.size), with: raw)
            }
        }
        func writeSegment(
            _ name: String,
            at offset: UInt64,
            vmaddr: UInt64,
            vmsize: UInt64,
            fileoff: UInt64,
            filesize: UInt64,
            prot: UInt32
        ) {
            store(UInt32(0x19), at: offset) // LC_SEGMENT_64
            store(UInt32(72), at: offset + 4)
            var nameBytes = Data(name.utf8.prefix(16))
            nameBytes.append(Data(count: 16 - nameBytes.count))
            data.replaceSubrange(Int(offset + 8)..<Int(offset + 24), with: nameBytes)
            store(vmaddr, at: offset + 24)
            store(vmsize, at: offset + 32)
            store(fileoff, at: offset + 40)
            store(filesize, at: offset + 48)
            store(prot, at: offset + 56)
            store(prot, at: offset + 60)
            store(UInt32(0), at: offset + 64)
            store(UInt32(0), at: offset + 68)
        }
        func writeFilesetEntry(
            _ entryID: String,
            at offset: UInt64,
            vmaddr: UInt64,
            fileoff: UInt64
        ) {
            let cmdSize: UInt32 = 56
            store(UInt32(0x8000_0035), at: offset) // LC_FILESET_ENTRY
            store(cmdSize, at: offset + 4)
            store(vmaddr, at: offset + 8)
            store(fileoff, at: offset + 16)
            store(UInt32(32), at: offset + 24) // entry_id offset
            store(UInt32(0), at: offset + 28)
            let bytes = Array(entryID.utf8) + [0]
            data.replaceSubrange(Int(offset + 32)..<(Int(offset + 32) + bytes.count), with: bytes)
        }

        if useFilesetContainer {
            // Top-level MH_FILESET header at 0: 3 LC_SEGMENT_64 + 1 LC_FILESET_ENTRY ("com.apple.kernel").
            store(UInt32(0xFEED_FACF), at: 0)
            store(UInt32(0x0100_000C), at: 4)
            store(UInt32(0x0000_0002), at: 8)
            store(UInt32(0x0000_000C), at: 12) // MH_FILESET
            store(UInt32(4), at: 16)
            store(UInt32(3 * 72 + 56), at: 20)
            writeSegment("__TEXT_EXEC", at: 32, vmaddr: baseVA + kernelTextExecOffset, vmsize: kernelTextExecSize, fileoff: kernelTextExecOffset, filesize: kernelTextExecSize, prot: 5)
            writeSegment("__PPLTEXT", at: 32 + 72, vmaddr: baseVA + pplTextOffset, vmsize: pplTextSize, fileoff: pplTextOffset, filesize: pplTextSize, prot: 5)
            writeSegment("__KEXT_EXEC", at: 32 + 144, vmaddr: baseVA + kextTextExecOffset, vmsize: kextTextExecSize, fileoff: kextTextExecOffset, filesize: kextTextExecSize, prot: 5)
            let kernelHeaderOffset: UInt64 = 0x1000
            writeFilesetEntry("com.apple.kernel", at: 32 + 216, vmaddr: baseVA + kernelHeaderOffset, fileoff: kernelHeaderOffset)

            // Inner com.apple.kernel Mach-O header listing only kernel __TEXT_EXEC (not __PPLTEXT).
            store(UInt32(0xFEED_FACF), at: kernelHeaderOffset)
            store(UInt32(0x0100_000C), at: kernelHeaderOffset + 4)
            store(UInt32(1), at: kernelHeaderOffset + 16)
            store(UInt32(72), at: kernelHeaderOffset + 20)
            writeSegment("__TEXT_EXEC", at: kernelHeaderOffset + 32, vmaddr: baseVA + kernelTextExecOffset, vmsize: kernelTextExecSize, fileoff: kernelTextExecOffset, filesize: kernelTextExecSize, prot: 5)
        } else {
            store(UInt32(0xFEED_FACF), at: 0)
            store(UInt32(0x0100_000C), at: 4)
            store(UInt32(3), at: 16)
            store(UInt32(3 * 72), at: 20)
            writeSegment("__TEXT_EXEC", at: 32, vmaddr: baseVA + kernelTextExecOffset, vmsize: kernelTextExecSize, fileoff: kernelTextExecOffset, filesize: kernelTextExecSize, prot: 5)
            writeSegment("__KEXT_EXEC", at: 32 + 72, vmaddr: baseVA + kextTextExecOffset, vmsize: kextTextExecSize, fileoff: kextTextExecOffset, filesize: kextTextExecSize, prot: 5)
            writeSegment("__DATA_CONST", at: 32 + 144, vmaddr: baseVA + dataOffset, vmsize: dataSize, fileoff: dataOffset, filesize: dataSize, prot: 3)
        }

        // Fill all executable ranges with NOP so zero runs exist only where requested.
        for range in [
            kernelTextExecOffset..<(kernelTextExecOffset + kernelTextExecSize),
            pplTextOffset..<(pplTextOffset + pplTextSize),
            kextTextExecOffset..<(kextTextExecOffset + kextTextExecSize),
        ] {
            var offset = range.lowerBound
            while offset + 4 <= range.upperBound {
                store(ARM64.nop, at: offset)
                offset += 4
            }
        }

        // Explicit zero run in com.apple.kernel __TEXT_EXEC.
        for i in 0..<zeroRunWords {
            store(UInt32(0), at: kernelZeroRunStart + i * 4)
        }
        // Optional __PPLTEXT zero run (must always be ignored).
        for i in 0..<pplZeroRunWords {
            store(UInt32(0), at: pplTextOffset + 0x40 + i * 4)
        }
        // Optional segment-tail zero run reaching kernelTextExecOffset + kernelTextExecSize.
        if tailZeroRunWords > 0 {
            let tailStart = kernelTextExecOffset + kernelTextExecSize - tailZeroRunWords * 4
            for i in 0..<tailZeroRunWords {
                store(UInt32(0), at: tailStart + i * 4)
            }
        }

        if includeExternalMethod {
            let shape = useA12Prologue ? Self.externalMethodA12 : Self.externalMethod27
            for (index, word) in shape.enumerated() {
                store(word, at: externalMethodOffset + UInt64(index * 4))
            }
            if replaceEntryWithNop {
                store(ARM64.nop, at: externalMethodOffset)
            }
            if duplicateExternalMethod {
                for (index, word) in shape.enumerated() {
                    store(word, at: externalMethodOffset + 0x100 + UInt64(index * 4))
                }
            }
        }

        // Optional claim on the tail cave.
        if zeroRunWords >= 155, claimCave != .none {
            let cave = kernelZeroRunStart + (zeroRunWords - 155) * 4
            let target = cave + 16
            switch claimCave {
            case .none:
                break
            case .directBranch:
                let branch = ARM64.encodeDirectBranch(link: false, instructionOffset: kernelTextExecOffset + 0x40, target: target)!
                store(branch, at: kernelTextExecOffset + 0x40)
            case .conditionalBranch:
                let delta = Int32(Int64(target) - Int64(kernelTextExecOffset + 0x40)) / 4
                let bEq = 0x5400_0000 | ((UInt32(bitPattern: delta) & 0x7_FFFF) << 5) | 0
                store(bEq, at: kernelTextExecOffset + 0x40)
            case .chainedPointer:
                let ptr = UInt64(0x8010_0000_0000_0000) | target
                store(ptr, at: dataOffset + 0x40)
            }
        }

        return BinaryImage(data: data)
    }
}

// MARK: - Emulated ARM64 Shim Executor

private enum ShimCallOutcome: Equatable {
    case interceptedDER(size: UInt32, payload: Data)
    case interceptedScalar(UInt64)
    case passthrough
}

private final class HybridAKSShimEmulator {
    private let image: BinaryImage
    private let layout: MachOLayout
    private let externalMethodOffset: UInt64
    private let entrySP: UInt64 = 0xFFFF_FFF1_0001_0000
    private let entryLR: UInt64 = 0xCAFE_BEEF_DEAD_1234

    // Simulated kernel-heap/stack memory addresses for IOExternalMethodArguments and buffers.
    private let argsAddr: UInt64 = 0xFFFF_FFF2_0000_1000
    private let scalarInAddr: UInt64 = 0xFFFF_FFF2_0000_2000
    private let scalarOutAddr: UInt64 = 0xFFFF_FFF2_0000_3000
    private let structOutAddr: UInt64 = 0xFFFF_FFF2_0000_4000

    init(image: BinaryImage, layout: MachOLayout, externalMethodOffset: UInt64) {
        self.image = image
        self.layout = layout
        self.externalMethodOffset = externalMethodOffset
    }

    func runDeviceStateCall(
        selector: UInt32,
        scalarInput: [UInt64]?,
        outCapacity: UInt32,
        hasDescriptor: Bool = false,
        nullOutputPointer: Bool = false
    ) throws -> ShimCallOutcome {
        var mem = [UInt64: UInt8]()
        write64(scalarInput != nil ? scalarInAddr : 0, at: argsAddr + 0x20, into: &mem)
        write32(UInt32(scalarInput?.count ?? 0), at: argsAddr + 0x28, into: &mem)
        if let scalarInput {
            for (i, val) in scalarInput.enumerated() {
                write64(val, at: scalarInAddr + UInt64(i * 8), into: &mem)
            }
        }
        write64(nullOutputPointer ? 0 : structOutAddr, at: argsAddr + 0x58, into: &mem)
        write32(outCapacity, at: argsAddr + 0x60, into: &mem)
        write64(hasDescriptor ? 0xFFFF_FFF2_0000_9000 : 0, at: argsAddr + 0x68, into: &mem)

        let result = try execute(selector: selector, argumentsAddress: argsAddr, mem: &mem)
        if result.passthrough {
            return .passthrough
        }
        XCTAssertEqual(result.x0, 0)
        let actualSize = read32(at: argsAddr + 0x60, from: mem)
        let payload = Data((0..<Int(actualSize)).map { mem[structOutAddr + UInt64($0)] ?? 0xAA })
        return .interceptedDER(size: actualSize, payload: payload)
    }

    func runLockStateCall(
        scalarInput: [UInt64],
        scalarOutputCount: UInt32 = 1,
        nullOutputPointer: Bool = false
    ) throws -> ShimCallOutcome {
        var mem = [UInt64: UInt8]()
        write64(scalarInAddr, at: argsAddr + 0x20, into: &mem)
        write32(UInt32(scalarInput.count), at: argsAddr + 0x28, into: &mem)
        for (i, val) in scalarInput.enumerated() {
            write64(val, at: scalarInAddr + UInt64(i * 8), into: &mem)
        }
        write64(nullOutputPointer ? 0 : scalarOutAddr, at: argsAddr + 0x48, into: &mem)
        write32(scalarOutputCount, at: argsAddr + 0x50, into: &mem)
        write64(0x1122_3344_5566_7788, at: scalarOutAddr, into: &mem)

        let result = try execute(selector: 7, argumentsAddress: argsAddr, mem: &mem)
        if result.passthrough {
            XCTAssertEqual(read64(at: scalarOutAddr, from: mem), 0x1122_3344_5566_7788)
            return .passthrough
        }
        XCTAssertEqual(result.x0, 0)
        return .interceptedScalar(read64(at: scalarOutAddr, from: mem))
    }

    func runNullArgumentsCall(selector: UInt32) throws -> ShimCallOutcome {
        var mem = [UInt64: UInt8]()
        let result = try execute(selector: selector, argumentsAddress: 0, mem: &mem)
        XCTAssertTrue(result.passthrough)
        return .passthrough
    }

    func runScalarClampCall(selector: UInt32, scalarInput: [UInt64]) throws -> UInt32 {
        var mem = [UInt64: UInt8]()
        write64(scalarInAddr, at: argsAddr + 0x20, into: &mem)
        write32(UInt32(scalarInput.count), at: argsAddr + 0x28, into: &mem)
        for (i, val) in scalarInput.enumerated() {
            write64(val, at: scalarInAddr + UInt64(i * 8), into: &mem)
        }
        let result = try execute(selector: selector, argumentsAddress: argsAddr, mem: &mem)
        XCTAssertTrue(result.passthrough)
        return read32(at: argsAddr + 0x28, from: mem)
    }

    func runNullScalarInputClampCall(selector: UInt32, count: UInt32) throws -> UInt32 {
        var mem = [UInt64: UInt8]()
        write64(0, at: argsAddr + 0x20, into: &mem)
        write32(count, at: argsAddr + 0x28, into: &mem)
        let result = try execute(selector: selector, argumentsAddress: argsAddr, mem: &mem)
        XCTAssertTrue(result.passthrough)
        return read32(at: argsAddr + 0x28, from: mem)
    }

    private struct ExecResult {
        let passthrough: Bool
        let x0: UInt64
    }

    private func execute(
        selector: UInt32,
        argumentsAddress: UInt64,
        mem: inout [UInt64: UInt8]
    ) throws -> ExecResult {
        var regs = [UInt64](repeating: 0, count: 32)
        // Sentinel values in preserved registers X19..X29 to prove zero clobbering.
        for r in 19...29 {
            regs[r] = 0x1000_0000_0000_0000 | UInt64(r)
        }
        regs[0] = 0xFFFF_FFF2_1111_0000 // this
        regs[1] = UInt64(selector)
        regs[2] = argumentsAddress
        regs[30] = entryLR
        var sp = entrySP
        var nFlag = false
        var zFlag = false
        var cFlag = false
        var vFlag = false

        var pc = try XCTUnwrap(layout.virtualAddress(forFileOffset: externalMethodOffset + 4))
        let resumeVA = try XCTUnwrap(layout.virtualAddress(forFileOffset: externalMethodOffset + 8))

        for _ in 0..<500 {
            if pc == resumeVA {
                XCTAssertEqual(regs[30], entryLR)
                for r in 19...29 {
                    XCTAssertEqual(regs[r], 0x1000_0000_0000_0000 | UInt64(r))
                }
                return ExecResult(passthrough: true, x0: regs[0])
            }
            let fileOff = try XCTUnwrap(layout.fileOffset(forVirtualAddress: pc))
            let word = try image.readUInt32(at: fileOff)

            if word == 0xD65F_0FFF { // RETAB
                XCTAssertEqual(sp, entrySP, "RETAB requires entry SP untouched")
                XCTAssertEqual(regs[30], entryLR)
                for r in 19...29 {
                    XCTAssertEqual(regs[r], 0x1000_0000_0000_0000 | UInt64(r))
                }
                return ExecResult(passthrough: false, x0: regs[0])
            } else if let target = ARM64.directBranchTarget(instruction: word, at: pc), (word & 0xFC00_0000) == 0x1400_0000 {
                pc = target
            } else if (word & 0xFF00_0010) == 0x5400_0000 { // B.cond
                let cond = word & 0xF
                let taken: Bool
                switch cond {
                case 0: taken = zFlag                 // EQ
                case 1: taken = !zFlag                // NE
                case 3: taken = !cFlag                // LO / CC
                case 10: taken = (nFlag == vFlag)     // GE
                default:
                    XCTFail("unexpected B.cond \(cond)")
                    return ExecResult(passthrough: false, x0: UInt64.max)
                }
                pc = taken ? try XCTUnwrap(ARM64.conditionalTarget(instruction: word, at: pc)) : (pc + 4)
            } else if (word & 0x7E00_0000) == 0x3400_0000 { // CBZ / CBNZ
                let is64 = (word >> 31) != 0
                let isNZ = ((word >> 24) & 1) != 0
                let rt = Int(word & 0x1F)
                let val = is64 ? regs[rt] : UInt64(UInt32(truncatingIfNeeded: regs[rt]))
                let taken = isNZ ? (val != 0) : (val == 0)
                pc = taken ? try XCTUnwrap(ARM64.conditionalTarget(instruction: word, at: pc)) : (pc + 4)
            } else if (word & 0xFF80_001F) == 0x7100_001F { // SUBS WZR, Wn, #imm12
                let rn = Int((word >> 5) & 0x1F)
                let imm = UInt32((word >> 10) & 0xFFF)
                let shift = (word >> 22) & 1
                let op2 = shift == 1 ? (imm << 12) : imm
                let a = UInt32(truncatingIfNeeded: regs[rn])
                let res = a &- op2
                nFlag = (res & 0x8000_0000) != 0
                zFlag = res == 0
                cFlag = a >= op2
                vFlag = Int32(bitPattern: a).subtractingReportingOverflow(Int32(bitPattern: op2)).overflow
                pc += 4
            } else if (word & 0xFF80_001F) == 0xB100_001F { // ADDS XZR, Xn, #imm12 (CMN)
                let rn = Int((word >> 5) & 0x1F)
                let imm = UInt64((word >> 10) & 0xFFF)
                let shift = (word >> 22) & 1
                let op2 = shift == 1 ? (imm << 12) : imm
                let a = regs[rn]
                let (ures, uovf) = a.addingReportingOverflow(op2)
                let (_, sovf) = Int64(bitPattern: a).addingReportingOverflow(Int64(bitPattern: op2))
                nFlag = (ures >> 63) != 0
                zFlag = ures == 0
                cFlag = uovf
                vFlag = sovf
                pc += 4
            } else if (word & 0xFFE0_FC1F) == 0xEB00_001F { // SUBS XZR, Xn, Xm (CMP 64)
                let rn = Int((word >> 5) & 0x1F)
                let rm = Int((word >> 16) & 0x1F)
                let a = regs[rn]
                let b = regs[rm]
                let res = a &- b
                nFlag = (res >> 63) != 0
                zFlag = res == 0
                cFlag = a >= b
                vFlag = Int64(bitPattern: a).subtractingReportingOverflow(Int64(bitPattern: b)).overflow
                pc += 4
            } else if (word & 0xFFFF_FC00) == 0x9340_7C00 { // SXTW Xd, Wn
                let rd = Int(word & 0x1F)
                let rn = Int((word >> 5) & 0x1F)
                regs[rd] = UInt64(bitPattern: Int64(Int32(truncatingIfNeeded: regs[rn])))
                pc += 4
            } else if (word & 0xFF80_0000) == 0xF100_0000 { // SUBS Xd, Xn, #imm12
                let rd = Int(word & 0x1F)
                let rn = Int((word >> 5) & 0x1F)
                let imm = UInt64((word >> 10) & 0xFFF)
                let a = regs[rn]
                let res = a &- imm
                regs[rd] = res
                nFlag = (res >> 63) != 0
                zFlag = res == 0
                cFlag = a >= imm
                vFlag = Int64(bitPattern: a).subtractingReportingOverflow(Int64(bitPattern: imm)).overflow
                pc += 4
            } else if (word & 0xFF80_03FF) == 0xD100_03FF { // SUB SP, SP, #imm12
                let imm = UInt64((word >> 10) & 0xFFF)
                let shift = (word >> 22) & 1
                sp &-= shift == 1 ? (imm << 12) : imm
                pc += 4
            } else if (word & 0xFFC0_0000) == 0xB940_0000 { // LDR Wt, [Xn, #imm12]
                let rt = Int(word & 0x1F)
                let rn = Int((word >> 5) & 0x1F)
                let imm = UInt64((word >> 10) & 0xFFF) * 4
                regs[rt] = UInt64(read32(at: regs[rn] + imm, from: mem))
                pc += 4
            } else if (word & 0xFFC0_0000) == 0xF940_0000 { // LDR Xt, [Xn, #imm12]
                let rt = Int(word & 0x1F)
                let rn = Int((word >> 5) & 0x1F)
                let imm = UInt64((word >> 10) & 0xFFF) * 8
                regs[rt] = read64(at: regs[rn] + imm, from: mem)
                pc += 4
            } else if (word & 0xFFC0_0000) == 0xB900_0000 { // STR Wt, [Xn, #imm12]
                let rt = Int(word & 0x1F)
                let rn = Int((word >> 5) & 0x1F)
                let imm = UInt64((word >> 10) & 0xFFF) * 4
                write32(UInt32(truncatingIfNeeded: regs[rt]), at: regs[rn] + imm, into: &mem)
                pc += 4
            } else if (word & 0xFFC0_0000) == 0xF900_0000 { // STR Xt, [Xn, #imm12]
                let rt = Int(word & 0x1F)
                let rn = Int((word >> 5) & 0x1F)
                let imm = UInt64((word >> 10) & 0xFFF) * 8
                write64(regs[rt], at: regs[rn] + imm, into: &mem)
                pc += 4
            } else if (word & 0xFFE0_FC1F) == 0x6B00_001F { // SUBS WZR, Wn, Wm (CMP 32)
                let rn = Int((word >> 5) & 0x1F)
                let rm = Int((word >> 16) & 0x1F)
                let a = UInt32(truncatingIfNeeded: regs[rn])
                let b = UInt32(truncatingIfNeeded: regs[rm])
                let res = a &- b
                nFlag = (res & 0x8000_0000) != 0
                zFlag = res == 0
                cFlag = a >= b
                vFlag = Int32(bitPattern: a).subtractingReportingOverflow(Int32(bitPattern: b)).overflow
                pc += 4
            } else if (word & 0xFF80_0000) == 0x1100_0000 { // ADD Wd, Wn, #imm12
                let rd = Int(word & 0x1F)
                let rn = Int((word >> 5) & 0x1F)
                let imm = UInt32((word >> 10) & 0xFFF)
                regs[rd] = UInt64(UInt32(truncatingIfNeeded: regs[rn]) &+ imm)
                pc += 4
            } else if (word & 0xFFFF_FC00) == 0xD37D_F000 { // LSL Xd, Xn, #3 (UBFM Xd, Xn, #61, #60)
                let rd = Int(word & 0x1F)
                let rn = Int((word >> 5) & 0x1F)
                regs[rd] = regs[rn] << 3
                pc += 4
            } else if (word & 0xFFE0_FC00) == 0xF860_6800 { // LDR Xt, [Xn, Xm]
                let rt = Int(word & 0x1F)
                let rn = Int((word >> 5) & 0x1F)
                let rm = Int((word >> 16) & 0x1F)
                let addr = regs[rn] &+ regs[rm]
                if let srcOff = layout.fileOffset(forVirtualAddress: addr) {
                    regs[rt] = try image.readUInt64(at: srcOff)
                } else {
                    regs[rt] = read64(at: addr, from: mem)
                }
                pc += 4
            } else if (word & 0xFFE0_FC00) == 0xF820_6800 { // STR Xt, [Xn, Xm]
                let rt = Int(word & 0x1F)
                let rn = Int((word >> 5) & 0x1F)
                let rm = Int((word >> 16) & 0x1F)
                write64(regs[rt], at: regs[rn] &+ regs[rm], into: &mem)
                pc += 4
            } else if (word & 0x9F00_0000) == 0x1000_0000 { // ADR Xd, #imm21
                let rd = Int(word & 0x1F)
                let immlo = Int64((word >> 29) & 0x3)
                let immhi = Int64((word >> 5) & 0x7_FFFF)
                let raw = (immhi << 2) | immlo
                let signed = (raw & (1 << 20)) == 0 ? raw : raw - (1 << 21)
                regs[rd] = UInt64(bitPattern: Int64(bitPattern: pc) &+ signed)
                pc += 4
            } else if (word & 0xFF80_0000) == 0x5280_0000 { // MOVZ Wd, #imm16
                let rd = Int(word & 0x1F)
                regs[rd] = UInt64((word >> 5) & 0xFFFF)
                pc += 4
            } else if (word & 0xFF80_0000) == 0xD280_0000 { // MOVZ Xd, #imm16
                let rd = Int(word & 0x1F)
                regs[rd] = UInt64((word >> 5) & 0xFFFF)
                pc += 4
            } else if (word & 0xFFE0_0000) == 0x72A0_0000 { // MOVK Wd, #imm16, LSL #16
                let rd = Int(word & 0x1F)
                let imm = UInt32((word >> 5) & 0xFFFF) << 16
                let low = UInt32(truncatingIfNeeded: regs[rd]) & 0xFFFF
                regs[rd] = UInt64(low | imm)
                pc += 4
            } else {
                XCTFail("unhandled instruction \(word.hex) at VA \(pc.hex)")
                return ExecResult(passthrough: false, x0: UInt64.max)
            }
        }
        XCTFail("emulator exceeded step limit")
        return ExecResult(passthrough: false, x0: UInt64.max)
    }

    private func write32(_ value: UInt32, at addr: UInt64, into mem: inout [UInt64: UInt8]) {
        for i in 0..<4 {
            mem[addr + UInt64(i)] = UInt8((value >> (i * 8)) & 0xFF)
        }
    }

    private func write64(_ value: UInt64, at addr: UInt64, into mem: inout [UInt64: UInt8]) {
        for i in 0..<8 {
            mem[addr + UInt64(i)] = UInt8((value >> (i * 8)) & 0xFF)
        }
    }

    private func read32(at addr: UInt64, from mem: [UInt64: UInt8]) -> UInt32 {
        (0..<4).reduce(0) { acc, i in
            acc | (UInt32(mem[addr + UInt64(i)] ?? 0) << (i * 8))
        }
    }

    private func read64(at addr: UInt64, from mem: [UInt64: UInt8]) -> UInt64 {
        (0..<8).reduce(0) { acc, i in
            acc | (UInt64(mem[addr + UInt64(i)] ?? 0) << (i * 8))
        }
    }
}
