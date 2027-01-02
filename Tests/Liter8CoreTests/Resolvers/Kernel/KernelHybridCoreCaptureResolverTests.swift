import XCTest
@testable import Liter8Core

final class KernelHybridCoreCaptureResolverTests: XCTestCase {
    func testResolvesAppliesAndReResolvesIdempotentlyOnSyntheticKernel() throws {
        let builder = SyntheticCoreCaptureKernel()
        let image = try builder.buildImage()
        let resolver = KernelHybridCoreCaptureResolver()

        let records = try resolver.resolve(in: image)
        XCTAssertEqual(records.map(\.id), [
            "kernel.hybrid-corecapture.allow-unknown-allowlist-key",
            "kernel.hybrid-corecapture.accept-unvalidated-key-count",
        ])
        XCTAssertEqual(Set(records.map(\.offset)).count, 2)
        XCTAssertEqual(records[0].offset, builder.loop1MissingKeyBranchOffset)
        XCTAssertEqual(records[1].offset, builder.loop2FailureBranchOffset)

        let applied = try GuardedPatchApplier.apply(records, to: image)
        XCTAssertEqual(applied.dispositions[records[0].id], .applied)
        XCTAssertEqual(applied.dispositions[records[1].id], .applied)

        let patchedImage = BinaryImage(data: applied.data)
        let patchedLoop1Word = try patchedImage.readUInt32(at: builder.loop1MissingKeyBranchOffset)
        XCTAssertEqual(
            ARM64.conditionalTarget(instruction: patchedLoop1Word, at: builder.loop1MissingKeyBranchOffset),
            builder.loop1HeadOffset
        )

        let patchedLoop2Word = try patchedImage.readUInt32(at: builder.loop2FailureBranchOffset)
        XCTAssertEqual(
            ARM64.directBranchTarget(instruction: patchedLoop2Word, at: builder.loop2FailureBranchOffset),
            builder.loop2SuccessTargetOffset
        )

        // Re-resolving and re-applying on an already-patched kernel is idempotent.
        let reresolved = try resolver.resolve(in: patchedImage)
        XCTAssertEqual(reresolved, records)

        let reapplied = try GuardedPatchApplier.apply(reresolved, to: patchedImage)
        XCTAssertEqual(reapplied.data, applied.data)
        XCTAssertEqual(reapplied.dispositions[records[0].id], .alreadyApplied)
        XCTAssertEqual(reapplied.dispositions[records[1].id], .alreadyApplied)
    }

    func testFailsClosedWhenUnifiedPolicyAlreadyPresent() throws {
        var builder = SyntheticCoreCaptureKernel()
        builder.includeUnifiedPolicyString = true
        XCTAssertThrowsError(try KernelHybridCoreCaptureResolver().resolve(in: try builder.buildImage())) { error in
            guard case PatchfinderError.noCandidate = error else {
                return XCTFail("expected noCandidate, got \(error)")
            }
        }
    }

    func testFailsClosedOnMissingOrAmbiguousAnchors() throws {
        let resolver = KernelHybridCoreCaptureResolver()

        var missingValidateStr = SyntheticCoreCaptureKernel()
        missingValidateStr.includeValidateString = false
        XCTAssertThrowsError(try resolver.resolve(in: try missingValidateStr.buildImage())) { error in
            guard case PatchfinderError.missingAnchor = error else {
                return XCTFail("expected missingAnchor, got \(error)")
            }
        }

        var missingSummaryStr = SyntheticCoreCaptureKernel()
        missingSummaryStr.includeSummaryString = false
        XCTAssertThrowsError(try resolver.resolve(in: try missingSummaryStr.buildImage())) { error in
            guard case PatchfinderError.missingAnchor = error else {
                return XCTFail("expected missingAnchor, got \(error)")
            }
        }

        var duplicateFunction = SyntheticCoreCaptureKernel()
        duplicateFunction.duplicateValidateFunction = true
        XCTAssertThrowsError(try resolver.resolve(in: try duplicateFunction.buildImage())) { error in
            guard case PatchfinderError.ambiguousCandidate = error else {
                return XCTFail("expected ambiguousCandidate, got \(error)")
            }
        }

        var wrongLoop2Preimage = SyntheticCoreCaptureKernel()
        wrongLoop2Preimage.corruptLoop2Branch = true
        XCTAssertThrowsError(try resolver.resolve(in: try wrongLoop2Preimage.buildImage())) { error in
            guard case PatchfinderError.noCandidate = error else {
                return XCTFail("expected noCandidate, got \(error)")
            }
        }
    }

    func testResolvesCoreCaptureOnReal22H390Kernelcache() throws {
        let packageFixture = liter8PrivateFixtureRoot(from: #filePath)
            .appendingPathComponent("offsets/22H390/kernelcache.release.iphone11.bin")
        let fallbackURL = URL(
            fileURLWithPath: "/Users/tretrauit/Documents/code/firmware-research/22H390/fixture-root/offsets/22H390/kernelcache.release.iphone11.bin"
        )
        let kcURL = FileManager.default.fileExists(atPath: packageFixture.path)
            ? packageFixture
            : fallbackURL
        guard FileManager.default.fileExists(atPath: kcURL.path) else {
            throw XCTSkip("local 22H390 raw kernelcache is absent")
        }

        let image = try BinaryImage(contentsOf: kcURL)
        let records = try KernelHybridCoreCaptureResolver().resolve(in: image)
        XCTAssertEqual(records.count, 2)
        XCTAssertEqual(records.map(\.id), [
            "kernel.hybrid-corecapture.allow-unknown-allowlist-key",
            "kernel.hybrid-corecapture.accept-unvalidated-key-count",
        ])

        let first = try GuardedPatchApplier.apply(records, to: image)
        XCTAssertTrue(first.dispositions.values.allSatisfy { $0 == .applied })

        let patched = BinaryImage(data: first.data)
        let secondResolve = try KernelHybridCoreCaptureResolver().resolve(in: patched)
        XCTAssertEqual(secondResolve, records)

        let second = try GuardedPatchApplier.apply(secondResolve, to: patched)
        XCTAssertEqual(second.data, first.data)
        XCTAssertTrue(second.dispositions.values.allSatisfy { $0 == .alreadyApplied })
    }
}

private struct SyntheticCoreCaptureKernel {
    var includeUnifiedPolicyString = false
    var includeValidateString = true
    var includeSummaryString = true
    var duplicateValidateFunction = false
    var corruptLoop2Branch = false

    let loop1HeadOffset: UInt64 = 0x20180
    let loop1MissingKeyBranchOffset: UInt64 = 0x201AC
    let loop2FailureBranchOffset: UInt64 = 0x20250
    let loop2SuccessTargetOffset: UInt64 = 0x20270

    func buildImage() throws -> BinaryImage {
        let totalSize = 0x40000
        var data = Data(count: totalSize)

        let textVM: UInt64 = 0xFFFF_FFF0_0700_0000
        let execVM: UInt64 = 0xFFFF_FFF0_0900_0000

        // Mach-O 64 header (2 LC_SEGMENT_64 commands)
        writeUInt32(MachOLayout.magic64, at: 0, into: &data)
        writeUInt32(2, at: 16, into: &data)
        writeUInt32(144, at: 20, into: &data)

        writeSegment(name: "__TEXT", vmaddr: textVM, vmsize: 0x10000, fileoff: 0x1000, filesize: 0xF000, prot: 1, at: 32, into: &data)
        writeSegment(name: "__TEXT_EXEC", vmaddr: execVM, vmsize: 0x20000, fileoff: 0x20000, filesize: 0x20000, prot: 5, at: 104, into: &data)

        let validateNameOff: UInt64 = 0x2000
        let validateObjOff: UInt64 = 0x2040
        let summaryFmtOff: UInt64 = 0x2080
        let unifiedPolicyOff: UInt64 = 0x2100

        if includeValidateString {
            writeCString("CCSetPropertiesValidate", at: validateNameOff, into: &data)
        }
        writeCString("CCSetPropertiesValidateCCObject", at: validateObjOff, into: &data)
        if includeSummaryString {
            writeCString("%s Dictionary has %d entries [%d succeeded %d failed]\n", at: summaryFmtOff, into: &data)
        }
        if includeUnifiedPolicyString {
            writeCString("UnifiedPolicy", at: unifiedPolicyOff, into: &data)
        }

        try emitValidateFunction(
            at: 0x20100,
            textVM: textVM,
            execVM: execVM,
            validateNameOff: validateNameOff,
            validateObjOff: validateObjOff,
            summaryFmtOff: summaryFmtOff,
            primary: true,
            into: &data
        )

        if duplicateValidateFunction {
            try emitValidateFunction(
                at: 0x22000,
                textVM: textVM,
                execVM: execVM,
                validateNameOff: validateNameOff,
                validateObjOff: validateObjOff,
                summaryFmtOff: summaryFmtOff,
                primary: false,
                into: &data
            )
        }

        return BinaryImage(data: data)
    }

    private func emitValidateFunction(
        at base: UInt64,
        textVM: UInt64,
        execVM: UInt64,
        validateNameOff: UInt64,
        validateObjOff: UInt64,
        summaryFmtOff: UInt64,
        primary: Bool,
        into data: inout Data
    ) throws {
        func va(_ off: UInt64) -> UInt64 {
            off < 0x10000 ? textVM + (off - 0x1000) : execVM + (off - 0x20000)
        }

        // Stub targets inside executable space
        let safeMetaCastOff = base + 0x1000
        let iologOff = base + 0x1020
        writeUInt32(ARM64.ret, at: safeMetaCastOff, into: &data)
        writeUInt32(ARM64.ret, at: iologOff, into: &data)

        writeUInt32(ARM64.pacibsp, at: base, into: &data)

        // Xref to "CCSetPropertiesValidate" at base+0x10
        try emitAdrpAdd(reg: 27, at: base + 0x10, targetVA: va(validateNameOff), pcVA: va(base + 0x10), into: &data)

        // Loop 1 head at base+0x80 (== loop1HeadOffset when base == 0x20000)
        let loop1Head = base + 0x80
        if primary { XCTAssertEqual(loop1Head, loop1HeadOffset) }
        writeUInt32(0xAA00_03F8, at: loop1Head, into: &data) // mov x24, x0
        writeUInt32(0xB400_0800, at: loop1Head + 4, into: &data) // cbz x0, +0x100 (loopDone)
        writeUInt32(0xD280_2611, at: loop1Head + 0x14, into: &data) // mov x17, #0x130
        writeUInt32(0xD73F_0911, at: loop1Head + 0x18, into: &data) // blraa x8, x17
        writeUInt32(0xAA1A_03E1, at: loop1Head + 0x24, into: &data) // mov x1, x26
        let blMetaCast = try XCTUnwrap(ARM64.encodeDirectBranch(link: true, instructionOffset: loop1Head + 0x28, target: safeMetaCastOff))
        writeUInt32(blMetaCast, at: loop1Head + 0x28, into: &data)

        let cbzMissing = loop1Head + 0x2C
        if primary { XCTAssertEqual(cbzMissing, loop1MissingKeyBranchOffset) }
        let cbzBool = loop1Head + 0x3C
        let errTarget = cbzBool + 4
        let cbzMissingWord = try XCTUnwrap(ARM64.encodeCompareBranch(like: 0xB400_0000, at: cbzMissing, target: errTarget))
        writeUInt32(cbzMissingWord, at: cbzMissing, into: &data)

        writeUInt32(0xF848_0E08, at: loop1Head + 0x34, into: &data) // ldr x8, [x16, #0x80]!
        writeUInt32(0xD73F_0911, at: loop1Head + 0x38, into: &data) // blraa x8, x17
        let cbzBoolWord = try XCTUnwrap(ARM64.encodeCompareBranch(like: 0x3400_0000, at: cbzBool, target: loop1Head))
        writeUInt32(cbzBoolWord, at: cbzBool, into: &data)

        // Error target immediately logs "CCSetPropertiesValidateCCObject" at +0x10 from errTarget
        try emitAdrpAdd(reg: 9, at: errTarget + 0x10, targetVA: va(validateObjOff), pcVA: va(errTarget + 0x10), into: &data)

        // Loop 2 body: tally eor w8, w0, #1 + add w26, w26, w8
        writeUInt32(0x5200_0008, at: base + 0x138, into: &data) // eor w8, w0, #1
        writeUInt32(0x0B08_035A, at: base + 0x13C, into: &data) // add w26, w26, w8

        let branchOff = base + 0x150
        let successOff = base + 0x170
        if primary {
            XCTAssertEqual(branchOff, loop2FailureBranchOffset)
            XCTAssertEqual(successOff, loop2SuccessTargetOffset)
        }
        let branchWord: UInt32 = (primary && corruptLoop2Branch)
            ? ARM64.nop
            : try XCTUnwrap(ARM64.encodeCompareBranch(like: 0x3400_001A, at: branchOff, target: successOff))
        writeUInt32(branchWord, at: branchOff, into: &data)

        try emitAdrpAdd(reg: 0, at: base + 0x158, targetVA: va(summaryFmtOff), pcVA: va(base + 0x158), into: &data)
        let blIOLog = try XCTUnwrap(ARM64.encodeDirectBranch(link: true, instructionOffset: base + 0x160, target: iologOff))
        writeUInt32(blIOLog, at: base + 0x160, into: &data)

        writeUInt32(0x5280_5799, at: base + 0x164, into: &data) // mov w25, #0x2bc
        writeUInt32(0x72BC_0019, at: base + 0x168, into: &data) // movk w25, #0xe000, lsl #16
        writeUInt32(try XCTUnwrap(ARM64.encodeDirectBranch(link: false, instructionOffset: base + 0x16C, target: base + 0x174)), at: base + 0x16C, into: &data)
        writeUInt32(0x5280_0019, at: successOff, into: &data) // mov w25, #0
        writeUInt32(0xAA19_03E0, at: base + 0x174, into: &data) // mov x0, x25
        writeUInt32(ARM64.ret, at: base + 0x178, into: &data)

        // End of function marker (`pacibsp` next function)
        writeUInt32(ARM64.pacibsp, at: base + 0x200, into: &data)
    }

    private func emitAdrpAdd(reg: UInt32, at offset: UInt64, targetVA: UInt64, pcVA: UInt64, into data: inout Data) throws {
        let adrp = try XCTUnwrap(ARM64.encodeADRP(register: reg, instructionOffset: pcVA, target: targetVA))
        let add = try XCTUnwrap(ARM64.encodeAddImmediate(destination: reg, source: reg, immediate: UInt32(targetVA & 0xFFF)))
        writeUInt32(adrp, at: offset, into: &data)
        writeUInt32(add, at: offset + 4, into: &data)
    }

    private func writeSegment(
        name: String,
        vmaddr: UInt64,
        vmsize: UInt64,
        fileoff: UInt64,
        filesize: UInt64,
        prot: UInt32,
        at offset: UInt64,
        into data: inout Data
    ) {
        writeUInt32(0x19, at: offset, into: &data)
        writeUInt32(72, at: offset + 4, into: &data)
        for (i, b) in name.utf8.prefix(16).enumerated() {
            data[Int(offset + 8) + i] = b
        }
        writeUInt64(vmaddr, at: offset + 24, into: &data)
        writeUInt64(vmsize, at: offset + 32, into: &data)
        writeUInt64(fileoff, at: offset + 40, into: &data)
        writeUInt64(filesize, at: offset + 48, into: &data)
        writeUInt32(prot, at: offset + 56, into: &data)
        writeUInt32(prot, at: offset + 60, into: &data)
        writeUInt32(0, at: offset + 64, into: &data)
        writeUInt32(0, at: offset + 68, into: &data)
    }

    private func writeCString(_ s: String, at offset: UInt64, into data: inout Data) {
        for (i, b) in (Array(s.utf8) + [0]).enumerated() {
            data[Int(offset) + i] = b
        }
    }

    private func writeUInt32(_ value: UInt32, at offset: UInt64, into data: inout Data) {
        var le = value.littleEndian
        withUnsafeBytes(of: &le) { raw in
            data.replaceSubrange(Int(offset)..<Int(offset + 4), with: raw)
        }
    }

    private func writeUInt64(_ value: UInt64, at offset: UInt64, into data: inout Data) {
        var le = value.littleEndian
        withUnsafeBytes(of: &le) { raw in
            data.replaceSubrange(Int(offset)..<Int(offset + 8), with: raw)
        }
    }
}
