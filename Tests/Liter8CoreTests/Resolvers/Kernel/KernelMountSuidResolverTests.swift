import Foundation
import XCTest
@testable import Liter8Core

/// Synthetic and real-fixture coverage for `KernelMountSuidResolver`.
///
/// Synthetic Mach-O images deliberately place `__TEXT_EXEC` and `__TEXT_CONST`
/// at virtual addresses distinct from their file offsets so any VA/offset mix-up
/// fails immediately.
final class KernelMountSuidResolverTests: XCTestCase {
    private let execFileBase: UInt64 = 0x4000
    private let execVMBase: UInt64 = 0xFFFF_FFF0_0814_8000
    private let execFileSize: UInt64 = 0x4000
    private let constFileBase: UInt64 = 0x8000
    private let constVMBase: UInt64 = 0xFFFF_FFF0_0700_0000
    private let constFileSize: UInt64 = 0x4000

    private let fingerprint22H390 = "xnu-11417.140.69.706.66~1/RELEASE_ARM64_T8020"
    private let fingerprint24A435 = "xnu-13432.2.10~2/RELEASE_ARM64_T8030"
    private let anchorText = "mount_common(): mount of %s filesystem failed with %d, but vnode list is not empty."

    private var funcStart: UInt64 { execFileBase + 0x100 }
    private var defaultUpdateOffset: UInt64 { execFileBase + 0x180 }

    // MARK: - Real 22H390 fixture (skips cleanly when private binaries are absent)

    private func kernel22H390URL() throws -> URL {
        let url = liter8PrivateFixtureRoot(from: #filePath)
            .appendingPathComponent("offsets/22H390/kernelcache.release.iphone11.bin")
        guard FileManager.default.fileExists(atPath: url.path) else {
            throw XCTSkip("local 22H390 kernelcache fixture is absent")
        }
        return url
    }

    func testResolvesAndAppliesIdempotentlyOnReal22H390Kernel() throws {
        let image = try BinaryImage(contentsOf: kernel22H390URL())
        let direct = try KernelMountSuidResolver().resolve(in: image)
        let required = try KernelMountSuidResolver.requiredRecords(in: image)

        XCTAssertEqual(direct, required)
        XCTAssertEqual(direct.map(\.id), [
            "kernel.mount-common.cmdflags-nosuid",
            "kernel.mount-common.force-nosuid",
            "kernel.mount-common.multilabel-nosuid",
        ])
        XCTAssertEqual(direct.map(\.originalWord), [0x5280_9EC9, 0x321D_0109, 0x5280_0109])
        XCTAssertEqual(direct.map(\.replacementWord), [0x5280_9FC9, 0x2A08_03E9, 0x5280_0009])

        let firstApply = try GuardedPatchApplier.apply(direct, to: image)
        for record in direct {
            XCTAssertEqual(firstApply.dispositions[record.id], .applied)
        }

        let patchedImage = BinaryImage(data: firstApply.data)
        let reResolved = try KernelMountSuidResolver().resolve(in: patchedImage)
        XCTAssertEqual(reResolved, direct)

        let secondApply = try GuardedPatchApplier.apply(reResolved, to: patchedImage)
        for record in direct {
            XCTAssertEqual(secondApply.dispositions[record.id], .alreadyApplied)
        }
        XCTAssertEqual(secondApply.data, firstApply.data)
    }

    func testRejectsPartialOrCorruptPreimageOnReal22H390Kernel() throws {
        let image = try BinaryImage(contentsOf: kernel22H390URL())
        let records = try KernelMountSuidResolver().resolve(in: image)
        let forceRecord = try XCTUnwrap(records.first { $0.id == "kernel.mount-common.force-nosuid" })

        // Mixed state: only force-nosuid applied while keepMask/multilabel remain stock.
        var partialData = image.data
        partialData.replaceSubrange(
            Int(forceRecord.offset)..<Int(forceRecord.offset) + 4,
            with: forceRecord.replacementBytes
        )
        let partialImage = BinaryImage(data: partialData)
        assertThrows(try KernelMountSuidResolver().resolve(in: partialImage)) {
            if case .noCandidate = $0 { return true } else { return false }
        }

        // Corrupted preimage rejected by GuardedPatchApplier.
        var corruptData = image.data
        corruptData[Int(forceRecord.offset)] ^= 0x01
        let corruptImage = BinaryImage(data: corruptData)
        assertThrows(try GuardedPatchApplier.apply(records, to: corruptImage)) {
            if case .preimageMismatch = $0 { return true } else { return false }
        }
    }

    func testBootJITAndBootSEPIncludeMountSuidOnReal22H390Kernel() throws {
        let image = try BinaryImage(contentsOf: kernel22H390URL())
        let expectedIDs = Set([
            "kernel.mount-common.cmdflags-nosuid",
            "kernel.mount-common.force-nosuid",
            "kernel.mount-common.multilabel-nosuid",
        ])

        for plan in [try KernelBootJITResolver().resolve(in: image),
                     try KernelBootWithSEPResolver().resolve(in: image)] {
            let suidRecords = plan.filter { expectedIDs.contains($0.id) }
            XCTAssertEqual(Set(suidRecords.map(\.id)), expectedIDs)
            let result = try GuardedPatchApplier.apply(plan, to: image)
            for id in expectedIDs {
                XCTAssertEqual(result.dispositions[id], .applied)
            }
        }
    }

    // MARK: - Synthetic resolution & register/constant independence

    func testResolvesAndReResolvesIdempotentlyOnSyntheticKernel() throws {
        let block = makeMountCommonBlock(
            baseReg: 19,
            flagByteOffset: 0x70,
            oldReg: 8,
            scratchReg: 9,
            flagsReg: 21,
            forcedReg: 9,
            clearMask: 0x6D8F_FB01,
            keepMask: 0x9270_04F6,
            multilabelTempReg: 9,
            tbzOffset: defaultUpdateOffset + 36,
            includeRdonlyFiddle: true,
            swapMergeOrder: false
        )
        let image = makeSyntheticKernel(
            blocks: [(defaultUpdateOffset, block)],
            includeAnchorString: true,
            xrefOffsets: [execFileBase + 0x420],
            fingerprint: fingerprint22H390
        )

        let records = try KernelMountSuidResolver().resolve(in: image)
        XCTAssertEqual(records.count, 3)
        XCTAssertEqual(records[0].offset, defaultUpdateOffset + 20) // keepLow MOVZ
        XCTAssertEqual(records[1].offset, defaultUpdateOffset + 36) // ORR -> MOV
        XCTAssertEqual(records[2].offset, defaultUpdateOffset + 60) // multilabel MOVZ #8 -> #0

        let first = try GuardedPatchApplier.apply(records, to: image)
        let patched = BinaryImage(data: first.data)
        let secondResolve = try KernelMountSuidResolver().resolve(in: patched)
        XCTAssertEqual(secondResolve, records)

        let secondApply = try GuardedPatchApplier.apply(secondResolve, to: patched)
        XCTAssertEqual(secondApply.data, first.data)
        XCTAssertTrue(secondApply.dispositions.values.allSatisfy { $0 == .alreadyApplied })
    }

    func testResolvesWithShiftedRegistersOffsetAndSwappedOrrOrder() throws {
        // Deliberately pick completely different registers (`x20`, `#0x78`, `w10`, `w11`, `w22`),
        // a different bitmask obeying `(~clearMask) ^ keepMask == 0x8`, and swapped `ORR` inputs.
        let block = makeMountCommonBlock(
            baseReg: 20,
            flagByteOffset: 0x78,
            oldReg: 10,
            scratchReg: 11,
            flagsReg: 22,
            forcedReg: 12,
            clearMask: 0xEEEF_FB01,      // ~clearMask = 0x1110_04FE
            keepMask: 0x1110_04F6,       // (~clearMask) ^ keepMask == 0x8
            multilabelTempReg: 13,
            tbzOffset: defaultUpdateOffset + 36,
            includeRdonlyFiddle: false,
            swapMergeOrder: true
        )
        let image = makeSyntheticKernel(
            blocks: [(defaultUpdateOffset, block)],
            includeAnchorString: true,
            xrefOffsets: [execFileBase + 0x420]
        )

        let records = try KernelMountSuidResolver().resolve(in: image)
        XCTAssertEqual(records.map(\.id), [
            "kernel.mount-common.cmdflags-nosuid",
            "kernel.mount-common.force-nosuid",
            "kernel.mount-common.multilabel-nosuid",
        ])

        let applied = try GuardedPatchApplier.apply(records, to: image)
        let reResolved = try KernelMountSuidResolver().resolve(in: BinaryImage(data: applied.data))
        XCTAssertEqual(reResolved, records)
    }

    // MARK: - Negative & fail-closed guards

    func testFailsWhenAnchorStringMissing() throws {
        let block = defaultStockBlock()
        let image = makeSyntheticKernel(
            blocks: [(defaultUpdateOffset, block)],
            includeAnchorString: false,
            xrefOffsets: []
        )
        assertThrows(try KernelMountSuidResolver().resolve(in: image)) {
            if case .missingAnchor = $0 { return true } else { return false }
        }
    }

    func testFailsWhenAnchorStringAmbiguous() throws {
        let block = defaultStockBlock()
        let image = makeSyntheticKernel(
            blocks: [(defaultUpdateOffset, block)],
            includeAnchorString: true,
            duplicateAnchorString: true,
            xrefOffsets: [execFileBase + 0x420]
        )
        assertThrows(try KernelMountSuidResolver().resolve(in: image)) {
            if case .ambiguousAnchor = $0 { return true } else { return false }
        }
    }

    func testFailsWhenXrefMissingOrAmbiguous() throws {
        let block = defaultStockBlock()
        let noXref = makeSyntheticKernel(
            blocks: [(defaultUpdateOffset, block)],
            includeAnchorString: true,
            xrefOffsets: []
        )
        assertThrows(try KernelMountSuidResolver().resolve(in: noXref)) {
            if case .noCandidate = $0 { return true } else { return false }
        }

        let twoXrefs = makeSyntheticKernel(
            blocks: [(defaultUpdateOffset, block)],
            includeAnchorString: true,
            xrefOffsets: [execFileBase + 0x420, execFileBase + 0x440]
        )
        assertThrows(try KernelMountSuidResolver().resolve(in: twoXrefs)) {
            if case .ambiguousCandidate = $0 { return true } else { return false }
        }
    }

    func testFailsWhenKeepMaskDiffersFromClearMaskByMoreThanNosuid() throws {
        // Bit 2 (0x4) is ALSO missing (`0x9270_04F2` vs `0x9270_04FE`), so delta is 0xC, not 0x8.
        let block = makeMountCommonBlock(
            baseReg: 19,
            flagByteOffset: 0x70,
            oldReg: 8,
            scratchReg: 9,
            flagsReg: 21,
            forcedReg: 9,
            clearMask: 0x6D8F_FB01,
            keepMask: 0x9270_04F2,
            multilabelTempReg: 9,
            tbzOffset: defaultUpdateOffset + 36,
            includeRdonlyFiddle: false,
            swapMergeOrder: false
        )
        let image = makeSyntheticKernel(
            blocks: [(defaultUpdateOffset, block)],
            includeAnchorString: true,
            xrefOffsets: [execFileBase + 0x420]
        )
        assertThrows(try KernelMountSuidResolver().resolve(in: image)) {
            if case .noCandidate = $0 { return true } else { return false }
        }
    }

    func testFailsWhenForceInstructionSetsWrongBitOrMixedPatchState() throws {
        var wrongBit = defaultStockBlock()
        // Index 8 is `orr w9, w8, #8`; replace with `orr w9, w8, #0x10` (0x321c0109).
        wrongBit[8] = 0x321C_0109
        let imageWrongBit = makeSyntheticKernel(
            blocks: [(defaultUpdateOffset, wrongBit)],
            includeAnchorString: true,
            xrefOffsets: [execFileBase + 0x420]
        )
        assertThrows(try KernelMountSuidResolver().resolve(in: imageWrongBit)) {
            if case .noCandidate = $0 { return true } else { return false }
        }

        // Mixed state: `orr w9, w8, #8` turned into `mov w9, w8` (`0x2a0803e9`),
        // while keepMask and multilabel stay stock.
        var mixed = defaultStockBlock()
        mixed[8] = 0x2A08_03E9
        let imageMixed = makeSyntheticKernel(
            blocks: [(defaultUpdateOffset, mixed)],
            includeAnchorString: true,
            xrefOffsets: [execFileBase + 0x420]
        )
        assertThrows(try KernelMountSuidResolver().resolve(in: imageMixed)) {
            if case .noCandidate = $0 { return true } else { return false }
        }
    }

    func testFailsWhenMultilabelBranchTestsWrongRegister() throws {
        var badTbz = defaultStockBlock()
        // Index 10 is `tbz w21, #0x1a, +0x20` (0x36d00115); change Rt from w21 to w22 (0x36d00116).
        badTbz[10] = 0x36D0_0116
        let image = makeSyntheticKernel(
            blocks: [(defaultUpdateOffset, badTbz)],
            includeAnchorString: true,
            xrefOffsets: [execFileBase + 0x420]
        )
        assertThrows(try KernelMountSuidResolver().resolve(in: image)) {
            if case .noCandidate = $0 { return true } else { return false }
        }
    }

    func testFailsWhenTwoFlagUpdateBlocksMatchInsideMountCommon() throws {
        let block = defaultStockBlock()
        let image = makeSyntheticKernel(
            blocks: [
                (defaultUpdateOffset, block),
                (defaultUpdateOffset + 0x100, block),
            ],
            includeAnchorString: true,
            xrefOffsets: [execFileBase + 0x420]
        )
        assertThrows(try KernelMountSuidResolver().resolve(in: image)) {
            if case .ambiguousCandidate = $0 { return true } else { return false }
        }
    }

    // MARK: - Profile opt-in gates

    func testRequiredRecordsGateRespectsProfileOptIn() throws {
        let block = defaultStockBlock()

        // Unregistered kernel: requiredRecords empty; standalone resolve probes cleanly.
        let unregistered = makeSyntheticKernel(
            blocks: [(defaultUpdateOffset, block)],
            includeAnchorString: true,
            xrefOffsets: [execFileBase + 0x420],
            fingerprint: nil
        )
        XCTAssertEqual(try KernelMountSuidResolver.requiredRecords(in: unregistered), [])
        XCTAssertEqual(try KernelMountSuidResolver().resolve(in: unregistered).count, 3)

        // Known iOS 27 profile without opt-in: requiredRecords empty; standalone still probes.
        let ios27 = makeSyntheticKernel(
            blocks: [(defaultUpdateOffset, block)],
            includeAnchorString: true,
            xrefOffsets: [execFileBase + 0x420],
            fingerprint: fingerprint24A435
        )
        XCTAssertEqual(try KernelMountSuidResolver.requiredRecords(in: ios27), [])
        XCTAssertEqual(try KernelMountSuidResolver().resolve(in: ios27).count, 3)

        // Known 22H390 profile with opt-in: requiredRecords emits the 3 records.
        let ios18 = makeSyntheticKernel(
            blocks: [(defaultUpdateOffset, block)],
            includeAnchorString: true,
            xrefOffsets: [execFileBase + 0x420],
            fingerprint: fingerprint22H390
        )
        XCTAssertEqual(try KernelMountSuidResolver.requiredRecords(in: ios18).count, 3)
    }

    // MARK: - Synthetic ARM64 Mach-O helpers

    private func defaultStockBlock() -> [UInt32] {
        makeMountCommonBlock(
            baseReg: 19,
            flagByteOffset: 0x70,
            oldReg: 8,
            scratchReg: 9,
            flagsReg: 21,
            forcedReg: 9,
            clearMask: 0x6D8F_FB01,
            keepMask: 0x9270_04F6,
            multilabelTempReg: 9,
            tbzOffset: defaultUpdateOffset + 32,
            includeRdonlyFiddle: false,
            swapMergeOrder: false
        )
    }

    private func makeMountCommonBlock(
        baseReg: UInt32,
        flagByteOffset: UInt32,
        oldReg: UInt32,
        scratchReg: UInt32,
        flagsReg: UInt32,
        forcedReg: UInt32,
        clearMask: UInt32,
        keepMask: UInt32,
        multilabelTempReg: UInt32,
        tbzOffset: UInt64,
        includeRdonlyFiddle: Bool,
        swapMergeOrder: Bool
    ) -> [UInt32] {
        precondition(flagByteOffset % 4 == 0)
        let imm12 = flagByteOffset / 4
        let ldrFlags: UInt32 = 0xB940_0000 | (imm12 << 10) | (baseReg << 5) | oldReg
        let movClearLo: UInt32 = 0x5280_0000 | ((clearMask & 0xFFFF) << 5) | scratchReg
        let movClearHi: UInt32 = 0x72A0_0000 | (((clearMask >> 16) & 0xFFFF) << 5) | scratchReg
        let andClear: UInt32 = 0x0A00_0000 | (scratchReg << 16) | (oldReg << 5) | oldReg
        let movKeepLo: UInt32 = 0x5280_0000 | ((keepMask & 0xFFFF) << 5) | scratchReg
        let movKeepHi: UInt32 = 0x72A0_0000 | (((keepMask >> 16) & 0xFFFF) << 5) | scratchReg
        let andKeep: UInt32 = 0x0A00_0000 | (scratchReg << 16) | (flagsReg << 5) | scratchReg
        let orrMerge: UInt32 = swapMergeOrder
            ? (0x2A00_0000 | (oldReg << 16) | (scratchReg << 5) | oldReg)
            : (0x2A00_0000 | (scratchReg << 16) | (oldReg << 5) | oldReg)
        let orrNosuid: UInt32 = 0x321D_0000 | (oldReg << 5) | forcedReg
        let strForced: UInt32 = 0xB900_0000 | (imm12 << 10) | (baseReg << 5) | forcedReg
        // `tbz Wflags, #0x1a, +0x20` skips the 7 instructions after tbz (+0x1c -> +0x20).
        let _ = tbzOffset
        let tbzMultilabel: UInt32 = 0x36D0_0000 | (8 << 5) | flagsReg
        let movMultilabelLo: UInt32 = 0x5280_0000 | (8 << 5) | multilabelTempReg
        let movMultilabelHi: UInt32 = 0x72A0_8000 | multilabelTempReg
        let orrMultilabel: UInt32 = 0x2A00_0000 | (multilabelTempReg << 16) | (oldReg << 5) | oldReg
        let strMultilabel: UInt32 = 0xB900_0000 | (imm12 << 10) | (baseReg << 5) | oldReg

        var words = [ldrFlags]
        if includeRdonlyFiddle {
            // `orr wOld, wOld, #1` (`0x3200_0000 | (old << 5) | old`).
            words.append(0x3200_0000 | (oldReg << 5) | oldReg)
        }
        words.append(contentsOf: [
            movClearLo,
            movClearHi,
            andClear,
            movKeepLo,
            movKeepHi,
            andKeep,
            orrMerge,
            orrNosuid,
            strForced,
            tbzMultilabel,
            ARM64.nop,
            ARM64.nop,
            ARM64.nop,
            movMultilabelLo,
            movMultilabelHi,
            orrMultilabel,
            strMultilabel,
        ])
        return words
    }

    private func makeSyntheticKernel(
        blocks: [(UInt64, [UInt32])],
        includeAnchorString: Bool,
        duplicateAnchorString: Bool = false,
        xrefOffsets: [UInt64],
        fingerprint: String? = nil
    ) -> BinaryImage {
        var data = Data(count: Int(constFileBase + constFileSize))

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
            store(UInt32(0x19), at: commandOffset) // LC_SEGMENT_64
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
        }

        func virtualAddress(_ fileOffset: UInt64) -> UInt64 {
            fileOffset >= constFileBase
                ? constVMBase + (fileOffset - constFileBase)
                : execVMBase + (fileOffset - execFileBase)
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
            name: "__TEXT_CONST",
            commandOffset: 104,
            vmAddress: constVMBase,
            fileOffset: constFileBase,
            fileSize: constFileSize,
            protection: 1
        )

        var off = execFileBase
        while off + 4 <= execFileBase + execFileSize {
            store(ARM64.nop, at: off)
            off += 4
        }

        // Enclose `mount_common` in PACIBSP ... PACIBSP delimiters.
        store(ARM64.pacibsp, at: funcStart)
        store(ARM64.pacibsp, at: execFileBase + 0x500)

        for (base, words) in blocks {
            for (index, word) in words.enumerated() {
                store(word, at: base + UInt64(index * 4))
            }
        }

        let stringOffset = constFileBase + 0x200
        if includeAnchorString {
            let bytes = Data((anchorText + "\0").utf8)
            data.replaceSubrange(Int(stringOffset)..<Int(stringOffset) + bytes.count, with: bytes)
            if duplicateAnchorString {
                let dupOffset = constFileBase + 0x300
                data.replaceSubrange(Int(dupOffset)..<Int(dupOffset) + bytes.count, with: bytes)
            }
        }

        let stringVA = virtualAddress(stringOffset)
        for xrefOffset in xrefOffsets {
            let pc = virtualAddress(xrefOffset)
            let targetPage = stringVA & ~UInt64(0xFFF)
            let pcPage = pc & ~UInt64(0xFFF)
            let pageDelta = Int64(bitPattern: targetPage &- pcPage) >> 12
            let immlo = UInt32(truncatingIfNeeded: pageDelta & 0x3)
            let immhi = UInt32(truncatingIfNeeded: (pageDelta >> 2) & 0x7_FFFF)
            let adrp = UInt32(0x9000_0000) | (immlo << 29) | (immhi << 5) | 0 // x0
            let addImm = UInt32(stringVA & 0xFFF)
            let add = UInt32(0x9100_0000) | (addImm << 10) | 0 // x0, x0, #off
            store(adrp, at: xrefOffset)
            store(add, at: xrefOffset + 4)
        }

        if let fingerprint {
            let fpBytes = Data((fingerprint + "\0").utf8)
            let fpOffset = Int(constFileBase + 0x600)
            data.replaceSubrange(fpOffset..<fpOffset + fpBytes.count, with: fpBytes)
        }

        return BinaryImage(data: data)
    }

    private func assertThrows<T>(
        _ expression: @autoclosure () throws -> T,
        matching predicate: (PatchfinderError) -> Bool,
        file: StaticString = #filePath,
        line: UInt = #line
    ) {
        do {
            _ = try expression()
            XCTFail("expected PatchfinderError to be thrown", file: file, line: line)
        } catch let error as PatchfinderError {
            XCTAssertTrue(predicate(error), "unexpected PatchfinderError: \(error)", file: file, line: line)
        } catch {
            XCTFail("unexpected error type: \(error)", file: file, line: line)
        }
    }
}
