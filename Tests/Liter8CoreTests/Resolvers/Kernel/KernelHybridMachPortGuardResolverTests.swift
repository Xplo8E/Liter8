import XCTest
@testable import Liter8Core

final class KernelHybridMachPortGuardResolverTests: XCTestCase {
    func testResolvesAppliesAndReResolvesIdempotentlyWith22H390Registers() throws {
        let builder = SyntheticMachPortGuardKernel()
        let image = try builder.buildImage()
        let resolver = KernelHybridMachPortGuardResolver()

        let records = try resolver.resolve(in: image)
        XCTAssertEqual(records.map(\.id), [
            "kernel.hybrid-mach-port-guard.connection-port-construct",
            "kernel.hybrid-mach-port-guard.connection-port-copyout",
        ])
        XCTAssertEqual(Set(records.map(\.offset)).count, 2)

        let constructRecord = records[0]
        XCTAssertEqual(constructRecord.offset, builder.constructTargetOffset)
        XCTAssertEqual(constructRecord.originalBytes, littleEndian(0x320F_056C)) // orr w12, w11, #0x60000
        XCTAssertEqual(constructRecord.replacementBytes, littleEndian(0x2A0B_03EC)) // mov w12, w11

        let copyoutRecord = records[1]
        XCTAssertEqual(copyoutRecord.offset, builder.copyoutTargetOffset)
        XCTAssertEqual(copyoutRecord.originalBytes, littleEndian(0x320F_0108)) // orr w8, w8, #0x20000
        XCTAssertEqual(copyoutRecord.replacementBytes, littleEndian(0xD503_201F)) // nop

        let applied = try GuardedPatchApplier.apply(records, to: image)
        XCTAssertEqual(applied.dispositions["kernel.hybrid-mach-port-guard.connection-port-construct"], .applied)
        XCTAssertEqual(applied.dispositions["kernel.hybrid-mach-port-guard.connection-port-copyout"], .applied)

        // Verify sibling MPO_SERVICE_PORT guard inside ipc_right_copyout stays untouched.
        let patchedImage = BinaryImage(data: applied.data)
        XCTAssertEqual(try patchedImage.readUInt32(at: builder.siblingServicePortOrrOffset), 0x320F_0108)

        // Re-resolving and re-applying on the already-patched image is idempotent.
        let reresolved = try resolver.resolve(in: patchedImage)
        XCTAssertEqual(reresolved, records)
        let reapplied = try GuardedPatchApplier.apply(reresolved, to: patchedImage)
        XCTAssertEqual(reapplied.data, applied.data)
        XCTAssertEqual(reapplied.dispositions["kernel.hybrid-mach-port-guard.connection-port-construct"], .alreadyApplied)
        XCTAssertEqual(reapplied.dispositions["kernel.hybrid-mach-port-guard.connection-port-copyout"], .alreadyApplied)
    }

    func testResolvesAndReResolvesWithAlternativeRegistersAndCompactLayout() throws {
        var builder = SyntheticMachPortGuardKernel()
        builder.useAlternativeRegistersAndCompactLayout = true
        let image = try builder.buildImage()
        let resolver = KernelHybridMachPortGuardResolver()

        let records = try resolver.resolve(in: image)
        XCTAssertEqual(records.count, 2)
        XCTAssertEqual(records[0].offset, builder.constructTargetOffset)
        // regVal=19 (w19), regScratch=20 (w20): orr w20, w19, #0x60000 -> mov w20, w19
        XCTAssertEqual(records[0].originalWord, 0x320F_0400 | (19 << 5) | 20)
        XCTAssertEqual(records[0].replacementWord, 0x2A00_03E0 | (19 << 16) | 20)

        XCTAssertEqual(records[1].offset, builder.copyoutTargetOffset)
        // regFlags=4 (w4): orr w4, w4, #0x20000 -> nop
        XCTAssertEqual(records[1].originalWord, 0x320F_0000 | (4 << 5) | 4)
        XCTAssertEqual(records[1].replacementWord, ARM64.nop)

        let applied = try GuardedPatchApplier.apply(records, to: image)
        let reresolved = try resolver.resolve(in: BinaryImage(data: applied.data))
        XCTAssertEqual(reresolved, records)
    }

    func testFailsClosedWhenSite1Missing() throws {
        var builder = SyntheticMachPortGuardKernel()
        builder.includeConstructBlock = false
        let image = try builder.buildImage()

        XCTAssertThrowsError(try KernelHybridMachPortGuardResolver().resolve(in: image)) { error in
            guard case PatchfinderError.missingAnchor = error else {
                return XCTFail("expected missingAnchor, got \(error)")
            }
        }
    }

    func testFailsClosedWhenSite2Missing() throws {
        var builder = SyntheticMachPortGuardKernel()
        builder.includeCopyoutBlock = false
        let image = try builder.buildImage()

        XCTAssertThrowsError(try KernelHybridMachPortGuardResolver().resolve(in: image)) { error in
            guard case PatchfinderError.missingAnchor = error else {
                return XCTFail("expected missingAnchor, got \(error)")
            }
        }
    }

    func testFailsClosedOnDuplicateOrAmbiguousBlocks() throws {
        let resolver = KernelHybridMachPortGuardResolver()

        var duplicateSite1 = SyntheticMachPortGuardKernel()
        duplicateSite1.duplicateConstructBlock = true
        XCTAssertThrowsError(try resolver.resolve(in: try duplicateSite1.buildImage())) { error in
            guard case PatchfinderError.ambiguousAnchor = error else {
                return XCTFail("expected ambiguousAnchor for duplicate site 1, got \(error)")
            }
        }

        var duplicateSite2 = SyntheticMachPortGuardKernel()
        duplicateSite2.duplicateCopyoutBlock = true
        XCTAssertThrowsError(try resolver.resolve(in: try duplicateSite2.buildImage())) { error in
            guard case PatchfinderError.ambiguousAnchor = error else {
                return XCTFail("expected ambiguousAnchor for duplicate site 2, got \(error)")
            }
        }
    }

    func testFailsClosedOnMalformedInstructionsOrControlFlow() throws {
        let resolver = KernelHybridMachPortGuardResolver()

        var badTst = SyntheticMachPortGuardKernel()
        badTst.constructTstOverride = 0x220A_017F // invalid/unexpected opcode instead of tst w11, #0x400000
        XCTAssertThrowsError(try resolver.resolve(in: try badTst.buildImage())) { error in
            guard case PatchfinderError.missingAnchor = error else {
                return XCTFail("expected missingAnchor on unexpected tst, got \(error)")
            }
        }

        var badCsel = SyntheticMachPortGuardKernel()
        badCsel.constructCselOverride = 0x1A8B_118B // wrong condition (ne instead of eq)
        XCTAssertThrowsError(try resolver.resolve(in: try badCsel.buildImage())) { error in
            guard case PatchfinderError.missingAnchor = error else {
                return XCTFail("expected missingAnchor on wrong csel, got \(error)")
            }
        }

        var missingSiblingTbz = SyntheticMachPortGuardKernel()
        missingSiblingTbz.includeSiblingTbz = false
        XCTAssertThrowsError(try resolver.resolve(in: try missingSiblingTbz.buildImage())) { error in
            guard case PatchfinderError.missingAnchor = error else {
                return XCTFail("expected missingAnchor on missing sibling tbz, got \(error)")
            }
        }

        var divergentDoneTarget = SyntheticMachPortGuardKernel()
        divergentDoneTarget.divergentCopyoutDoneTarget = true
        XCTAssertThrowsError(try resolver.resolve(in: try divergentDoneTarget.buildImage())) { error in
            guard case PatchfinderError.missingAnchor = error else {
                return XCTFail("expected missingAnchor on divergent copyout exit targets, got \(error)")
            }
        }

        var nonExecutableOnly = SyntheticMachPortGuardKernel()
        nonExecutableOnly.placeInDataSegmentOnly = true
        XCTAssertThrowsError(try resolver.resolve(in: try nonExecutableOnly.buildImage())) { error in
            guard case PatchfinderError.missingAnchor = error else {
                return XCTFail("expected missingAnchor when executable segments are absent, got \(error)")
            }
        }

        // Pattern in non-executable __DATA_CONST must be ignored (neither matched nor treated as duplicate).
        var decoysInNonExecData = SyntheticMachPortGuardKernel()
        decoysInNonExecData.emitDecoysInDataSegment = true
        let decoyRecords = try resolver.resolve(in: try decoysInNonExecData.buildImage())
        XCTAssertEqual(decoyRecords.count, 2)
        XCTAssertEqual(decoyRecords[0].offset, decoysInNonExecData.constructTargetOffset)
        XCTAssertEqual(decoyRecords[1].offset, decoysInNonExecData.copyoutTargetOffset)

        // Modified target word (not original and not expected replacement) must fail closed.
        var unexpectedConstructTarget = SyntheticMachPortGuardKernel()
        unexpectedConstructTarget.constructTargetOverride = ARM64.nop
        XCTAssertThrowsError(try resolver.resolve(in: try unexpectedConstructTarget.buildImage())) { error in
            guard case PatchfinderError.missingAnchor = error else {
                return XCTFail("expected missingAnchor on unexpected construct target word, got \(error)")
            }
        }

        var unexpectedCopyoutTarget = SyntheticMachPortGuardKernel()
        unexpectedCopyoutTarget.copyoutTargetOverride = 0x2A08_03E8 // mov w8, w8 instead of orr/nop
        XCTAssertThrowsError(try resolver.resolve(in: try unexpectedCopyoutTarget.buildImage())) { error in
            guard case PatchfinderError.missingAnchor = error else {
                return XCTFail("expected missingAnchor on unexpected copyout target word, got \(error)")
            }
        }

        // Non-Mach-O image must fail closed via MachOLayout validation.
        let nonMachO = BinaryImage(data: Data(repeating: 0, count: 0x1000))
        XCTAssertThrowsError(try resolver.resolve(in: nonMachO)) { error in
            guard case PatchfinderError.invalidFixture = error else {
                return XCTFail("expected invalidFixture for non-Mach-O input, got \(error)")
            }
        }
    }

    func testFailsClosedOnDamagedPreimageInApplierWithoutPartialMutation() throws {
        let builder = SyntheticMachPortGuardKernel()
        let image = try builder.buildImage()
        let records = try KernelHybridMachPortGuardResolver().resolve(in: image)

        // Corrupt site 1 -> rejects before touching site 2.
        var corruptedSite1 = image.data
        corruptedSite1[Int(builder.constructTargetOffset)] ^= 0x01
        XCTAssertThrowsError(
            try GuardedPatchApplier.apply(records, to: BinaryImage(data: corruptedSite1))
        ) { error in
            guard case PatchfinderError.preimageMismatch(let id, _, _, _) = error else {
                return XCTFail("expected preimageMismatch, got \(error)")
            }
            XCTAssertEqual(id, "kernel.hybrid-mach-port-guard.connection-port-construct")
        }

        // Corrupt site 2 -> rejects before mutating site 1 (all-or-nothing).
        var corruptedSite2 = image.data
        corruptedSite2[Int(builder.copyoutTargetOffset)] ^= 0x01
        XCTAssertThrowsError(
            try GuardedPatchApplier.apply(records, to: BinaryImage(data: corruptedSite2))
        ) { error in
            guard case PatchfinderError.preimageMismatch(let id, _, _, _) = error else {
                return XCTFail("expected preimageMismatch, got \(error)")
            }
            XCTAssertEqual(id, "kernel.hybrid-mach-port-guard.connection-port-copyout")
        }
    }

    // MARK: - Helpers

    private func littleEndian(_ word: UInt32) -> Data {
        var le = word.littleEndian
        return withUnsafeBytes(of: &le) { Data($0) }
    }
}

private struct SyntheticMachPortGuardKernel {
    var includeConstructBlock = true
    var duplicateConstructBlock = false
    var includeCopyoutBlock = true
    var duplicateCopyoutBlock = false

    var useAlternativeRegistersAndCompactLayout = false
    var constructTstOverride: UInt32?
    var constructCselOverride: UInt32?
    var constructTargetOverride: UInt32?
    var copyoutTargetOverride: UInt32?
    var includeSiblingTbz = true
    var divergentCopyoutDoneTarget = false
    var placeInDataSegmentOnly = false
    var emitDecoysInDataSegment = false

    var constructTargetOffset: UInt64 { 0x4024 }

    var copyoutBlockOffset: UInt64 { 0x4200 }

    var copyoutTargetOffset: UInt64 {
        useAlternativeRegistersAndCompactLayout
            ? copyoutBlockOffset + 0x20
            : copyoutBlockOffset + 0x48
    }

    var siblingServicePortOrrOffset: UInt64 {
        copyoutTargetOffset + 0x20
    }

    func buildImage() throws -> BinaryImage {
        var data = Data(count: 0x9000)

        if includeConstructBlock {
            emitConstructBlock(at: 0x4010, into: &data)
            if duplicateConstructBlock {
                emitConstructBlock(at: 0x4100, into: &data)
            }
        }

        if includeCopyoutBlock {
            try emitCopyoutBlock(at: copyoutBlockOffset, into: &data)
            if duplicateCopyoutBlock {
                try emitCopyoutBlock(at: 0x4400, into: &data)
            }
        }

        if emitDecoysInDataSegment {
            emitConstructBlock(at: 0x8100, into: &data)
            try emitCopyoutBlock(at: 0x8200, into: &data)
        }

        writeMachOHeader(into: &data)
        return BinaryImage(data: data)
    }

    private func emitConstructBlock(at start: UInt64, into data: inout Data) {
        let regTmp: UInt32
        let regOrig: UInt32
        let regFlag: UInt32
        let regFlagSrc: UInt32
        let regVal: UInt32
        let regScratch: UInt32
        let regPort: UInt32

        if useAlternativeRegistersAndCompactLayout {
            regTmp = 6
            regOrig = 5
            regFlag = 7
            regFlagSrc = 15
            regVal = 19
            regScratch = 20
            regPort = 21
        } else {
            regTmp = 14
            regOrig = 13
            regFlag = 12
            regFlagSrc = 12
            regVal = 11
            regScratch = 12
            regPort = 10
        }

        var c = start
        // +0x00: orr wTmp, wOrig, #0x20000
        emit(0x320F_0000 | (regOrig << 5) | regTmp, at: &c, into: &data)
        // +0x04: ands wFlag, wFlagSrc, wVal, lsr #22
        emit(0x6A40_5800 | (regVal << 16) | (regFlagSrc << 5) | regFlag, at: &c, into: &data)
        // +0x08: csel wVal, wTmp, wOrig, ne
        emit(0x1A80_1000 | (regOrig << 16) | (regTmp << 5) | regVal, at: &c, into: &data)
        // +0x0c: tbnz wFlag, #0, +0x8
        emit(0x3700_0040 | regFlag, at: &c, into: &data)
        // +0x10: tbnz wVal, #0x16, +0x14
        emit(0x37B0_00A0 | regVal, at: &c, into: &data)
        // +0x14 (target): orr wScratch, wVal, #0x60000
        emit(constructTargetOverride ?? (0x320F_0400 | (regVal << 5) | regScratch), at: &c, into: &data)
        // +0x18: tst wVal, #0x400000
        emit(constructTstOverride ?? (0x720A_001F | (regVal << 5)), at: &c, into: &data)
        // +0x1c: csel wVal, wScratch, wVal, eq
        emit(constructCselOverride ?? (0x1A80_0000 | (regVal << 16) | (regScratch << 5) | regVal), at: &c, into: &data)
        // +0x20: str wVal, [xPort, #8]
        emit(0xB900_0800 | (regPort << 5) | regVal, at: &c, into: &data)
        emit(0xD65F_0FFF, at: &c, into: &data) // retab
    }

    private func emitCopyoutBlock(at start: UInt64, into data: inout Data) throws {
        let regPort: UInt32
        let regTmp0: UInt32
        let regTmp1: UInt32
        let regFlags: UInt32
        let regTmp2: UInt32
        let regComb: UInt32
        let regPtr: UInt32

        if useAlternativeRegistersAndCompactLayout {
            regPort = 22
            regTmp0 = 2
            regTmp1 = 3
            regFlags = 4
            regTmp2 = 5
            regComb = 5
            regPtr = 17
        } else {
            regPort = 20
            regTmp0 = 8
            regTmp1 = 9
            regFlags = 8
            regTmp2 = 10
            regComb = 9
            regPtr = 16
        }

        let target = useAlternativeRegistersAndCompactLayout ? start + 0x20 : start + 0x48
        let skipTarget = target + 12
        let doneTarget = skipTarget + 0x40

        var c = start
        // +0x00: ldr wTmp0, [xPort]
        emit(0xB940_0000 | (regPort << 5) | regTmp0, at: &c, into: &data)
        // +0x04: and wTmp1, wTmp0, #0x400
        emit(0x1216_0000 | (regTmp0 << 5) | regTmp1, at: &c, into: &data)
        // +0x08: ldr wFlags, [xPort, #8]
        emit(0xB940_0800 | (regPort << 5) | regFlags, at: &c, into: &data)
        // +0x0c: and wTmp2, wFlags, #0x400000
        emit(0x120A_0000 | (regFlags << 5) | regTmp2, at: &c, into: &data)
        // +0x10: orr wComb, ...
        if useAlternativeRegistersAndCompactLayout {
            emit(0x2A00_0000 | (regTmp1 << 16) | (regTmp2 << 5) | regComb, at: &c, into: &data)
        } else {
            emit(0x2A00_0000 | (regTmp2 << 16) | (regTmp1 << 5) | regComb, at: &c, into: &data)
        }
        // +0x14: cbnz wComb, skipTarget
        emit(try encodeCBNZ32(register: regComb, at: c, target: skipTarget), at: &c, into: &data)
        // +0x18: ldr xPtr, [xPort, #0x88]
        emit(0xF940_4400 | (regPort << 5) | regPtr, at: &c, into: &data)

        if !useAlternativeRegistersAndCompactLayout {
            // Padding simulating PAC autda/xpacd verification before target - 4.
            while c < target - 4 {
                emit(ARM64.nop, at: &c, into: &data)
            }
        }

        // target - 4: cbz xPtr, doneTarget
        emit(try encodeCBZ64(register: regPtr, at: c, target: doneTarget), at: &c, into: &data)
        // target: orr wFlags, wFlags, #0x20000
        emit(copyoutTargetOverride ?? (0x320F_0000 | (regFlags << 5) | regFlags), at: &c, into: &data)
        // target + 4: str wFlags, [xPort, #8]
        emit(0xB900_0800 | (regPort << 5) | regFlags, at: &c, into: &data)
        // target + 8: b doneTarget
        guard let branchDone = ARM64.encodeDirectBranch(link: false, instructionOffset: c, target: doneTarget) else {
            throw PatchfinderError.invalidPatch(id: "synthetic", reason: "failed B encode")
        }
        emit(branchDone, at: &c, into: &data)

        // skipTarget: tbz wFlags, #0x16, doneTarget (unless test removes/diverges it)
        let tbzTarget = divergentCopyoutDoneTarget ? (doneTarget + 4) : doneTarget
        if includeSiblingTbz {
            emit(try encodeTBZ32(register: regFlags, bit: 0x16, at: c, target: tbzTarget), at: &c, into: &data)
        } else {
            emit(ARM64.nop, at: &c, into: &data)
        }

        // Sibling MPO_SERVICE_PORT path at skipTarget + 0x14 == target + 0x20 (must stay untouched).
        var sibling = target + 0x20
        emit(0x320F_0000 | (regFlags << 5) | regFlags, at: &sibling, into: &data)
        emit(0xB900_0800 | (regPort << 5) | regFlags, at: &sibling, into: &data)

        var doneCursor = doneTarget
        emit(0xD65F_0FFF, at: &doneCursor, into: &data) // retab
    }

    private func encodeCBNZ32(register: UInt32, at offset: UInt64, target: UInt64) throws -> UInt32 {
        let delta = Int64(bitPattern: target) - Int64(bitPattern: offset)
        let words = delta / 4
        guard delta.isMultiple(of: 4), words >= -(1 << 18), words < (1 << 18) else {
            throw PatchfinderError.invalidPatch(id: "synthetic", reason: "CBNZ out of range")
        }
        return 0x3500_0000 | ((UInt32(truncatingIfNeeded: words) & 0x7_FFFF) << 5) | register
    }

    private func encodeCBZ64(register: UInt32, at offset: UInt64, target: UInt64) throws -> UInt32 {
        let delta = Int64(bitPattern: target) - Int64(bitPattern: offset)
        let words = delta / 4
        guard delta.isMultiple(of: 4), words >= -(1 << 18), words < (1 << 18) else {
            throw PatchfinderError.invalidPatch(id: "synthetic", reason: "CBZ out of range")
        }
        return 0xB400_0000 | ((UInt32(truncatingIfNeeded: words) & 0x7_FFFF) << 5) | register
    }

    private func encodeTBZ32(register: UInt32, bit: UInt32, at offset: UInt64, target: UInt64) throws -> UInt32 {
        let delta = Int64(bitPattern: target) - Int64(bitPattern: offset)
        let words = delta / 4
        guard bit < 32, delta.isMultiple(of: 4), words >= -(1 << 13), words < (1 << 13) else {
            throw PatchfinderError.invalidPatch(id: "synthetic", reason: "TBZ out of range")
        }
        return 0x3600_0000
            | (bit << 19)
            | ((UInt32(truncatingIfNeeded: words) & 0x3FFF) << 5)
            | register
    }

    private func emit(_ word: UInt32, at offset: inout UInt64, into data: inout Data) {
        var le = word.littleEndian
        let bytes = withUnsafeBytes(of: &le) { Data($0) }
        data.replaceSubrange(Int(offset)..<(Int(offset) + 4), with: bytes)
        offset += 4
    }

    private func writeMachOHeader(into data: inout Data) {
        let textProt: UInt32 = placeInDataSegmentOnly ? 1 : 5
        var cmd = Data()
        // LC_SEGMENT_64 __TEXT + __text section (0x4000..0x8000)
        appendUInt32(0x19, to: &cmd)
        appendUInt32(72 + 80, to: &cmd)
        appendFixedString(placeInDataSegmentOnly ? "__DATA_CONST" : "__TEXT", count: 16, to: &cmd)
        appendUInt64(0xFFFF_FFF0_0700_4000, to: &cmd)
        appendUInt64(0x8000, to: &cmd)
        appendUInt64(0, to: &cmd)
        appendUInt64(0x8000, to: &cmd)
        appendUInt32(textProt, to: &cmd)
        appendUInt32(textProt, to: &cmd)
        appendUInt32(1, to: &cmd)
        appendUInt32(0, to: &cmd)

        appendFixedString(placeInDataSegmentOnly ? "__const" : "__text", count: 16, to: &cmd)
        appendFixedString(placeInDataSegmentOnly ? "__DATA_CONST" : "__TEXT", count: 16, to: &cmd)
        appendUInt64(0xFFFF_FFF0_0700_8000, to: &cmd)
        appendUInt64(0x4000, to: &cmd)
        appendUInt32(0x4000, to: &cmd)
        appendUInt32(2, to: &cmd)
        appendUInt32(0, to: &cmd)
        appendUInt32(0, to: &cmd)
        appendUInt32(placeInDataSegmentOnly ? 0 : 0x8000_0400, to: &cmd)
        appendUInt32(0, to: &cmd)
        appendUInt32(0, to: &cmd)
        appendUInt32(0, to: &cmd)

        // LC_SEGMENT_64 __DATA_CONST + __const section (0x8000..0x9000, non-executable)
        appendUInt32(0x19, to: &cmd)
        appendUInt32(72 + 80, to: &cmd)
        appendFixedString("__DATA_CONST", count: 16, to: &cmd)
        appendUInt64(0xFFFF_FFF0_0700_C000, to: &cmd)
        appendUInt64(0x1000, to: &cmd)
        appendUInt64(0x8000, to: &cmd)
        appendUInt64(0x1000, to: &cmd)
        appendUInt32(1, to: &cmd)
        appendUInt32(1, to: &cmd)
        appendUInt32(1, to: &cmd)
        appendUInt32(0, to: &cmd)

        appendFixedString("__const", count: 16, to: &cmd)
        appendFixedString("__DATA_CONST", count: 16, to: &cmd)
        appendUInt64(0xFFFF_FFF0_0700_C000, to: &cmd)
        appendUInt64(0x1000, to: &cmd)
        appendUInt32(0x8000, to: &cmd)
        appendUInt32(0, to: &cmd)
        appendUInt32(0, to: &cmd)
        appendUInt32(0, to: &cmd)
        appendUInt32(0, to: &cmd)
        appendUInt32(0, to: &cmd)
        appendUInt32(0, to: &cmd)
        appendUInt32(0, to: &cmd)

        var header = Data()
        appendUInt32(0xFEED_FACF, to: &header)
        appendUInt32(0x0100_000C, to: &header)
        appendUInt32(0, to: &header)
        appendUInt32(2, to: &header)
        appendUInt32(2, to: &header)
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
