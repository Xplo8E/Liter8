import XCTest
@testable import Liter8Core

final class KernelHybridHIDEventResolverTests: XCTestCase {
    func testResolvesAppliesAndReResolvesIdempotentlyOnSyntheticKernel() throws {
        let builder = SyntheticHIDKernel()
        let image = try builder.buildImage()
        let resolver = KernelHybridHIDEventResolver()

        let records = try resolver.resolve(in: image)
        XCTAssertEqual(records.count, 175) // 169 shim words + 6 semantic hooks
        XCTAssertEqual(Set(records.map(\.offset)).count, records.count)

        let shimRecords = records.dropLast(6)
        let expectedCave = builder.zeroRunStart + 512 * 4
        XCTAssertEqual(shimRecords.first?.offset, expectedCave)
        XCTAssertEqual(shimRecords.last?.offset, expectedCave + 168 * 4)

        let hookRecords = Array(records.suffix(6))
        XCTAssertEqual(hookRecords.map(\.id), [
            "kernel.hybrid-hid-event.get-length-node",
            "kernel.hybrid-hid-event.get-length-keep-child-hdr",
            "kernel.hybrid-hid-event.read-bytes-root-depth",
            "kernel.hybrid-hid-event.append-compute-size",
            "kernel.hybrid-hid-event.append-write-data",
            "kernel.hybrid-hid-event.append-child-header",
        ])
        XCTAssertEqual(hookRecords[0].offset, builder.getLengthNodeHookOffset)
        XCTAssertEqual(hookRecords[1].offset, builder.getLengthChildSubOffset)
        XCTAssertEqual(hookRecords[2].offset, builder.readBytesTailOffset)
        XCTAssertEqual(hookRecords[3].offset, builder.appendComputeSizeOffset)
        XCTAssertEqual(hookRecords[4].offset, builder.appendWriteDataOffset)
        XCTAssertEqual(hookRecords[5].offset, builder.appendChildCallOffset)

        let applied = try GuardedPatchApplier.apply(records, to: image)
        XCTAssertTrue(applied.dispositions.values.allSatisfy { $0 == .applied })

        let patched = BinaryImage(data: applied.data)
        XCTAssertEqual(
            ARM64.branchLinkTarget(
                instruction: try patched.readUInt32(at: builder.getLengthNodeHookOffset),
                at: builder.getLengthNodeHookOffset
            ),
            expectedCave
        )
        XCTAssertEqual(try patched.readUInt32(at: builder.getLengthChildSubOffset), 0xAA08_03F4)
        XCTAssertEqual(
            ARM64.directBranchTarget(
                instruction: try patched.readUInt32(at: builder.readBytesTailOffset),
                at: builder.readBytesTailOffset
            ),
            expectedCave + 27 * 4
        )
        XCTAssertEqual(
            ARM64.branchLinkTarget(
                instruction: try patched.readUInt32(at: builder.appendComputeSizeOffset),
                at: builder.appendComputeSizeOffset
            ),
            expectedCave + 29 * 4
        )
        XCTAssertEqual(
            ARM64.branchLinkTarget(
                instruction: try patched.readUInt32(at: builder.appendChildCallOffset),
                at: builder.appendChildCallOffset
            ),
            expectedCave + 55 * 4
        )
        XCTAssertEqual(
            ARM64.branchLinkTarget(
                instruction: try patched.readUInt32(at: builder.appendWriteDataOffset),
                at: builder.appendWriteDataOffset
            ),
            expectedCave + 75 * 4
        )

        // Idempotent re-resolve and re-apply
        let reresolved = try resolver.resolve(in: patched)
        XCTAssertEqual(reresolved, records)

        let reapplied = try GuardedPatchApplier.apply(reresolved, to: patched)
        XCTAssertEqual(reapplied.data, applied.data)
        XCTAssertTrue(reapplied.dispositions.values.allSatisfy { $0 == .alreadyApplied })
    }

    func testFailsClosedOnMissingAmbiguousPartialOrDamagedInputs() throws {
        let resolver = KernelHybridHIDEventResolver()

        var missingGetLength = SyntheticHIDKernel()
        missingGetLength.includeGetLength = false
        XCTAssertThrowsError(try resolver.resolve(in: try missingGetLength.buildImage())) { error in
            guard case PatchfinderError.missingAnchor = error else {
                return XCTFail("expected missingAnchor, got \(error)")
            }
        }

        var duplicateGetLength = SyntheticHIDKernel()
        duplicateGetLength.duplicateGetLength = true
        XCTAssertThrowsError(try resolver.resolve(in: try duplicateGetLength.buildImage())) { error in
            guard case PatchfinderError.ambiguousCandidate = error else {
                return XCTFail("expected ambiguousCandidate, got \(error)")
            }
        }

        var missingReadBytes = SyntheticHIDKernel()
        missingReadBytes.includeReadBytes = false
        XCTAssertThrowsError(try resolver.resolve(in: try missingReadBytes.buildImage())) { error in
            guard case PatchfinderError.missingAnchor = error else {
                return XCTFail("expected missingAnchor, got \(error)")
            }
        }

        var duplicateReadBytes = SyntheticHIDKernel()
        duplicateReadBytes.duplicateReadBytes = true
        XCTAssertThrowsError(try resolver.resolve(in: try duplicateReadBytes.buildImage())) { error in
            guard case PatchfinderError.ambiguousCandidate = error else {
                return XCTFail("expected ambiguousCandidate, got \(error)")
            }
        }

        var smallCave = SyntheticHIDKernel()
        smallCave.zeroRunWords = 1200 // < headSlack (512) + shim (169) + tailReserve (1024)
        XCTAssertThrowsError(try resolver.resolve(in: try smallCave.buildImage())) { error in
            guard case PatchfinderError.noCandidate = error else {
                return XCTFail("expected noCandidate, got \(error)")
            }
        }

        var badPreimage = SyntheticHIDKernel()
        badPreimage.corruptAppendBytesComputeSize = true
        XCTAssertThrowsError(try resolver.resolve(in: try badPreimage.buildImage())) { error in
            guard case PatchfinderError.missingAnchor = error else {
                return XCTFail("expected missingAnchor, got \(error)")
            }
        }

        // Partial patch (only keep-child-hdr mutated) must fail closed
        let clean = SyntheticHIDKernel()
        let baseData = try clean.buildImage().data
        var partialData = baseData
        partialData.replaceSubrange(
            Int(clean.getLengthChildSubOffset)..<Int(clean.getLengthChildSubOffset + 4),
            with: withUnsafeBytes(of: UInt32(0xAA08_03F4).littleEndian) { Data($0) }
        )
        XCTAssertThrowsError(try resolver.resolve(in: BinaryImage(data: partialData))) { error in
            guard case PatchfinderError.noCandidate = error else {
                return XCTFail("expected noCandidate on partial patch, got \(error)")
            }
        }

        // Damaged cave word in already-patched image must fail closed
        let records = try resolver.resolve(in: BinaryImage(data: baseData))
        var patchedData = try GuardedPatchApplier.apply(records, to: BinaryImage(data: baseData)).data
        let firstShimOffset = Int(records[0].offset)
        patchedData.replaceSubrange(
            firstShimOffset..<(firstShimOffset + 4),
            with: withUnsafeBytes(of: UInt32(0xD503_201F).littleEndian) { Data($0) }
        )
        XCTAssertThrowsError(try resolver.resolve(in: BinaryImage(data: patchedData))) { error in
            guard case PatchfinderError.noCandidate = error else {
                return XCTFail("expected noCandidate on tampered shim, got \(error)")
            }
        }
    }

    func testResolvesAppliesAndStaysDisjointOnReal22H390Kernelcache() throws {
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
        let hidRecords = try KernelHybridHIDEventResolver().resolve(in: image)
        XCTAssertEqual(hidRecords.count, 175)
        XCTAssertEqual(Set(hidRecords.map(\.offset)).count, hidRecords.count)

        let first = try GuardedPatchApplier.apply(hidRecords, to: image)
        XCTAssertTrue(first.dispositions.values.allSatisfy { $0 == .applied })

        let patched = BinaryImage(data: first.data)
        let secondResolve = try KernelHybridHIDEventResolver().resolve(in: patched)
        XCTAssertEqual(secondResolve, hidRecords)

        let second = try GuardedPatchApplier.apply(secondResolve, to: patched)
        XCTAssertEqual(second.data, first.data)
        XCTAssertTrue(second.dispositions.values.allSatisfy { $0 == .alreadyApplied })

        // Verify zero cave or hook overlap with all sibling hybrid resolvers
        let combined = hidRecords
            + (try KernelHybridSysctlResolver().resolve(in: image))
            + (try KernelHybridIOMFBResolver().resolve(in: image))
            + (try KernelHybridAKSPassthroughResolver().resolve(in: image))
            + (try KernelHybridCoreCaptureResolver().resolve(in: image))
        XCTAssertEqual(Set(combined.map(\.offset)).count, combined.count)
        let combinedApplied = try GuardedPatchApplier.apply(combined, to: image)
        XCTAssertTrue(combinedApplied.dispositions.values.allSatisfy { $0 == .applied })
    }
}

private struct SyntheticHIDKernel {
    var includeGetLength = true
    var duplicateGetLength = false
    var includeReadBytes = true
    var duplicateReadBytes = false
    var corruptAppendBytesComputeSize = false
    var zeroRunWords: UInt64 = 2400

    let zeroRunStart: UInt64 = 0x10000

    let getLengthOffset: UInt64 = 0x20000
    let getLengthHelperOffset: UInt64 = 0x20010
    let getLengthNodeHookOffset: UInt64 = 0x20038
    let getLengthChildSubOffset: UInt64 = 0x200B4
    let appendBytesOffset: UInt64 = 0x200EC
    let appendComputeSizeOffset: UInt64 = 0x2010C
    let appendWriteDataOffset: UInt64 = 0x20130
    let appendChildCallOffset: UInt64 = 0x201AC
    let readBytesOffset: UInt64 = 0x20444
    let readBytesTailOffset: UInt64 = 0x20470
    let memcpyOffset: UInt64 = 0x21000

    func buildImage() throws -> BinaryImage {
        let totalSize = 0x30000
        var data = Data(count: totalSize)

        let textVM: UInt64 = 0xFFFF_FFF0_0700_0000
        let execVM: UInt64 = 0xFFFF_FFF0_0900_0000

        // Single-Mach-O with __TEXT and __TEXT_EXEC (offset-equal 64-bit layout)
        writeUInt32(MachOLayout.magic64, at: 0, into: &data)
        writeUInt32(2, at: 16, into: &data)
        writeUInt32(144, at: 20, into: &data)

        writeSegment(name: "__TEXT", vmaddr: textVM, vmsize: 0x10000, fileoff: 0x1000, filesize: 0xF000, prot: 1, at: 32, into: &data)
        writeSegment(name: "__TEXT_EXEC", vmaddr: execVM, vmsize: 0x20000, fileoff: 0x10000, filesize: 0x20000, prot: 5, at: 104, into: &data)

        // Fill __TEXT_EXEC with non-zero sentinel NOPs outside the intended zero run
        var fill = UInt64(0x10000)
        let zeroEnd = zeroRunStart + zeroRunWords * 4
        while fill + 4 <= UInt64(totalSize) {
            if fill < zeroRunStart || fill >= zeroEnd {
                writeUInt32(ARM64.nop, at: fill, into: &data)
            }
            fill += 4
        }

        // memcpy stub
        writeUInt32(ARM64.pacibsp, at: memcpyOffset, into: &data)
        writeUInt32(ARM64.ret, at: memcpyOffset + 4, into: &data)

        if includeGetLength {
            writeGetLengthAndHelper(base: getLengthOffset, into: &data)
        }
        if duplicateGetLength {
            writeGetLengthAndHelper(base: 0x22000, into: &data)
        }

        writeAppendBytes(into: &data)

        if includeReadBytes {
            writeReadBytes(base: readBytesOffset, into: &data)
        }
        if duplicateReadBytes {
            writeReadBytes(base: 0x23000, into: &data)
        }

        return BinaryImage(data: data)
    }

    private func writeGetLengthAndHelper(base: UInt64, into data: inout Data) {
        let helper = base + 0x10
        let bToHelper = ARM64.encodeDirectBranch(link: false, instructionOffset: base + 12, target: helper)!
        let blHelperSelf = ARM64.encodeDirectBranch(link: true, instructionOffset: base + 0xAC, target: helper)!

        writeUInt32(ARM64.btiC, at: base + 0x00, into: &data)
        writeUInt32(0x9101_3001, at: base + 0x04, into: &data) // add x1, x0, #0x4c
        writeUInt32(0xB900_4C1F, at: base + 0x08, into: &data) // str wzr, [x0, #0x4c]
        writeUInt32(bToHelper, at: base + 0x0C, into: &data)   // b helper

        writeUInt32(ARM64.pacibsp, at: helper, into: &data)
        writeUInt32(0xAA01_03F3, at: helper + 0x18, into: &data) // mov x19, x1
        writeUInt32(0xAA00_03F5, at: helper + 0x1C, into: &data) // mov x21, x0
        writeUInt32(0xA941_0008, at: helper + 0x20, into: &data) // ldp x8, x0, [x0, #0x10]
        writeUInt32(0xB940_0108, at: helper + 0x24, into: &data) // ldr w8, [x8]
        writeUInt32(0x9100_7114, at: helper + 0x28, into: &data) // add x20, x8, #0x1c (nodeHookOffset = base + 0x38)
        writeUInt32(blHelperSelf, at: helper + 0x9C, into: &data) // bl helper (base + 0xAC)
        writeUInt32(0x8B00_0288, at: helper + 0xA0, into: &data) // add x8, x20, x0
        writeUInt32(0xD100_7114, at: helper + 0xA4, into: &data) // sub x20, x8, #0x1c (childSubOffset = base + 0xB4)
        writeUInt32(0xB400_0093, at: helper + 0xB4, into: &data) // cbz x19, +0x10
        writeUInt32(0xB940_0268, at: helper + 0xB8, into: &data) // ldr w8, [x19]
        writeUInt32(0x1100_0508, at: helper + 0xBC, into: &data) // add w8, w8, #1
        writeUInt32(0xB900_0268, at: helper + 0xC0, into: &data) // str w8, [x19]
        writeUInt32(0xD65F_0FFF, at: helper + 0xD8, into: &data) // retab
    }

    private func writeAppendBytes(into data: inout Data) {
        let base = appendBytesOffset
        let blMemcpy = ARM64.encodeDirectBranch(link: true, instructionOffset: appendWriteDataOffset, target: memcpyOffset)!
        let blSelf = ARM64.encodeDirectBranch(link: true, instructionOffset: appendChildCallOffset, target: base)!

        writeUInt32(ARM64.pacibsp, at: base, into: &data)
        writeUInt32(0xAA01_03F5, at: base + 0x18, into: &data) // mov x21, x1
        writeUInt32(0xF940_0801, at: base + 0x1C, into: &data) // ldr x1, [x0, #0x10]
        writeUInt32(corruptAppendBytesComputeSize ? ARM64.nop : 0xB940_0033, at: appendComputeSizeOffset, into: &data) // ldr w19, [x1]
        writeUInt32(0xEB02_027F, at: base + 0x24, into: &data) // cmp x19, x2
        writeUInt32(0xAA02_03F4, at: base + 0x34, into: &data) // mov x20, x2
        writeUInt32(0xAA00_03F6, at: base + 0x38, into: &data) // mov x22, x0
        writeUInt32(0xAA15_03E0, at: base + 0x3C, into: &data) // mov x0, x21
        writeUInt32(0xAA13_03E2, at: base + 0x40, into: &data) // mov x2, x19
        writeUInt32(blMemcpy, at: appendWriteDataOffset, into: &data)
        writeUInt32(0x8B13_02A1, at: base + 0xB8, into: &data) // add x1, x21, x19
        writeUInt32(0xCB13_0282, at: base + 0xBC, into: &data) // sub x2, x20, x19
        writeUInt32(blSelf, at: appendChildCallOffset, into: &data)
        writeUInt32(0x8B13_0013, at: base + 0xC4, into: &data) // add x19, x0, x19
        writeUInt32(0xD65F_0FFF, at: base + 0xE8, into: &data) // retab
    }

    private func writeReadBytes(base: UInt64, into data: inout Data) {
        let bAppend = ARM64.encodeDirectBranch(link: false, instructionOffset: base + 44, target: appendBytesOffset)!
        let words: [UInt32] = [
            ARM64.btiC,
            0xF100_7042,
            0x5400_0062,
            0xD280_0000,
            ARM64.ret,
            0x2949_2408,
            0xB900_1829,
            0xA943_2809,
            0xA900_2829,
            0x2902_7C28,
            0x9100_7021,
            bAppend,
        ]
        for (i, w) in words.enumerated() {
            writeUInt32(w, at: base + UInt64(i * 4), into: &data)
        }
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
        writeUInt32(0x19, at: offset, into: &data) // LC_SEGMENT_64
        writeUInt32(72, at: offset + 4, into: &data)
        var nameBytes = Data(name.utf8.prefix(16))
        while nameBytes.count < 16 { nameBytes.append(0) }
        data.replaceSubrange(Int(offset + 8)..<Int(offset + 24), with: nameBytes)
        writeUInt64(vmaddr, at: offset + 24, into: &data)
        writeUInt64(vmsize, at: offset + 32, into: &data)
        writeUInt64(fileoff, at: offset + 40, into: &data)
        writeUInt64(filesize, at: offset + 48, into: &data)
        writeUInt32(prot, at: offset + 56, into: &data)
        writeUInt32(prot, at: offset + 60, into: &data)
    }

    private func writeUInt32(_ value: UInt32, at offset: UInt64, into data: inout Data) {
        withUnsafeBytes(of: value.littleEndian) {
            data.replaceSubrange(Int(offset)..<Int(offset + 4), with: $0)
        }
    }

    private func writeUInt64(_ value: UInt64, at offset: UInt64, into data: inout Data) {
        withUnsafeBytes(of: value.littleEndian) {
            data.replaceSubrange(Int(offset)..<Int(offset + 8), with: $0)
        }
    }
}
