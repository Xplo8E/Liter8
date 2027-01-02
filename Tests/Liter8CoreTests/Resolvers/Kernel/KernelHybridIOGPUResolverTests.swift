import XCTest
@testable import Liter8Core

final class KernelHybridIOGPUResolverTests: XCTestCase {
    func testResolvesAppliesAndReResolvesIdempotentlyOnSyntheticFilesetKernel() throws {
        let builder = SyntheticIOGPUKernel(useFileset: true, useChainedPointers: true)
        let image = try builder.buildImage()
        let resolver = KernelHybridIOGPUResolver()

        let records = try resolver.resolve(in: image)
        XCTAssertEqual(records.count, 50) // 5 metadata/size edits + 41 shim words + 4 branch hooks
        XCTAssertEqual(Set(records.map(\.offset)).count, 50)

        XCTAssertEqual(records[0].id, "kernel.hybrid-iogpu.entitled-new-command-queue-size")
        XCTAssertEqual(records[0].offset, builder.entitledTableOffset + 7 * 24 + 12)
        XCTAssertEqual(records[0].originalBytes, Data([0x08, 0x04, 0x00, 0x00]))
        XCTAssertEqual(records[0].replacementBytes, Data([0xFF, 0xFF, 0xFF, 0xFF]))

        XCTAssertEqual(records[1].id, "kernel.hybrid-iogpu.restricted-new-command-queue-size")
        XCTAssertEqual(records[1].offset, builder.restrictedTableOffset + 7 * 24 + 12)
        XCTAssertEqual(records[1].replacementBytes, Data([0xFF, 0xFF, 0xFF, 0xFF]))

        XCTAssertEqual(records[2].id, "kernel.hybrid-iogpu.entitled-submit-scalar-out")
        XCTAssertEqual(records[2].offset, builder.entitledTableOffset + 26 * 24 + 16)
        XCTAssertEqual(records[2].originalBytes, Data([0x00, 0x00, 0x00, 0x00]))
        XCTAssertEqual(records[2].replacementBytes, Data([0x01, 0x00, 0x00, 0x00]))

        XCTAssertEqual(records[3].id, "kernel.hybrid-iogpu.restricted-submit-scalar-out")
        XCTAssertEqual(records[3].offset, builder.restrictedTableOffset + 26 * 24 + 16)
        XCTAssertEqual(records[3].replacementBytes, Data([0x01, 0x00, 0x00, 0x00]))

        XCTAssertEqual(records[4].id, "kernel.hybrid-iogpu.new-resource-return-size-floor")
        XCTAssertEqual(records[4].offset, builder.devNewResSizeCheckOffset)
        XCTAssertEqual(records[4].originalBytes, Data([0x29, 0x41, 0x01, 0x91]))    // add x9, x9, #0x50
        XCTAssertEqual(records[4].replacementBytes, Data([0x29, 0x61, 0x01, 0x91])) // add x9, x9, #0x58

        // Must pick com.apple.kernel's cave + 1024 words despite larger decoy run in IOGPUFamily
        let expectedCave = builder.kernelCaveOffset + 1024 * 4
        for idx in 0..<41 {
            XCTAssertEqual(records[5 + idx].id, "kernel.hybrid-iogpu.shim.\(idx)")
            XCTAssertEqual(records[5 + idx].offset, expectedCave + UInt64(idx * 4))
            XCTAssertEqual(records[5 + idx].originalBytes, Data([0, 0, 0, 0]))
        }

        let shimWords = (0..<41).map { idx -> UInt32 in
            records[5 + idx].replacementBytes.withUnsafeBytes { UInt32(littleEndian: $0.loadUnaligned(as: UInt32.self)) }
        }
        // Key semantic opcodes across all 4 shim sections
        XCTAssertEqual(shimWords[0], 0x7100_183F)  // cmp w1, #6
        XCTAssertEqual(shimWords[4], 0x1100_0421)  // add w1, w1, #1
        XCTAssertEqual(shimWords[8], 0xF940_1848)  // ldr x8, [x2, #0x30]
        XCTAssertEqual(shimWords[11], 0x7110_213F) // cmp w9, #0x408
        XCTAssertEqual(shimWords[18], 0xF940_2448) // ldr x8, [x2, #0x48]
        XCTAssertEqual(shimWords[20], 0xF900_011F) // str xzr, [x8]
        XCTAssertEqual(shimWords[23], 0x3500_0213) // cbnz w19, +16 (-> mov x0, x19)
        XCTAssertEqual(shimWords[38], 0xF900_0D1F) // str xzr, [x8, #0x18]

        let hookRecords = Array(records.suffix(4))
        XCTAssertEqual(hookRecords.map(\.id), [
            "kernel.hybrid-iogpu.external-method-hook",
            "kernel.hybrid-iogpu.new-command-queue-hook",
            "kernel.hybrid-iogpu.submit-command-buffers-hook",
            "kernel.hybrid-iogpu.new-resource-return-hook",
        ])

        let first = try GuardedPatchApplier.apply(records, to: image)
        XCTAssertTrue(first.dispositions.values.allSatisfy { $0 == .applied })

        let patched = BinaryImage(data: first.data)
        XCTAssertEqual(
            ARM64.directBranchTarget(instruction: try patched.readUInt32(at: builder.extMethodHookOffset), at: builder.extMethodHookOffset),
            expectedCave
        )
        XCTAssertEqual(
            ARM64.directBranchTarget(instruction: try patched.readUInt32(at: builder.newCQOffset + 4), at: builder.newCQOffset + 4),
            expectedCave + 8 * 4
        )
        XCTAssertEqual(
            ARM64.directBranchTarget(instruction: try patched.readUInt32(at: builder.submitOffset + 4), at: builder.submitOffset + 4),
            expectedCave + 18 * 4
        )
        XCTAssertEqual(
            ARM64.directBranchTarget(instruction: try patched.readUInt32(at: builder.newResEpilogueOffset), at: builder.newResEpilogueOffset),
            expectedCave + 23 * 4
        )

        // Verify cave return branches
        XCTAssertEqual(
            ARM64.directBranchTarget(instruction: try patched.readUInt32(at: expectedCave + 6 * 4), at: expectedCave + 6 * 4),
            builder.extMethodHookOffset + 4
        )
        XCTAssertEqual(
            ARM64.directBranchTarget(instruction: try patched.readUInt32(at: expectedCave + 7 * 4), at: expectedCave + 7 * 4),
            builder.extMethodSuperOffset
        )
        XCTAssertEqual(
            ARM64.directBranchTarget(instruction: try patched.readUInt32(at: expectedCave + 14 * 4), at: expectedCave + 14 * 4),
            builder.newCQOffset + 8
        )
        XCTAssertEqual(
            ARM64.directBranchTarget(instruction: try patched.readUInt32(at: expectedCave + 22 * 4), at: expectedCave + 22 * 4),
            builder.submitOffset + 8
        )
        XCTAssertEqual(
            ARM64.directBranchTarget(instruction: try patched.readUInt32(at: expectedCave + 40 * 4), at: expectedCave + 40 * 4),
            builder.newResEpilogueOffset + 4
        )

        // Idempotent re-resolve & re-apply
        let secondRecords = try resolver.resolve(in: patched)
        XCTAssertEqual(secondRecords, records)
        let second = try GuardedPatchApplier.apply(secondRecords, to: patched)
        XCTAssertEqual(second.data, first.data)
        XCTAssertTrue(second.dispositions.values.allSatisfy { $0 == .alreadyApplied })
    }

    func testResolvesNonFilesetPlainVirtualAddressKernelImage() throws {
        let builder = SyntheticIOGPUKernel(useFileset: false, useChainedPointers: false)
        let image = try builder.buildImage()
        let records = try KernelHybridIOGPUResolver().resolve(in: image)
        XCTAssertEqual(records.count, 50)

        let applied = try GuardedPatchApplier.apply(records, to: image)
        XCTAssertTrue(applied.dispositions.values.allSatisfy { $0 == .applied })
    }

    func testFailsClosedOnMissingAmbiguousPartialAndMismatchedInputs() throws {
        let resolver = KernelHybridIOGPUResolver()

        var missingFileset = SyntheticIOGPUKernel(useFileset: true)
        missingFileset.omitIOGPUFileset = true
        XCTAssertThrowsError(try resolver.resolve(in: try missingFileset.buildImage())) { error in
            guard case PatchfinderError.missingAnchor = error else {
                return XCTFail("expected missingAnchor, got \(error)")
            }
        }

        var missingAnchor = SyntheticIOGPUKernel()
        missingAnchor.includeNewResString = false
        XCTAssertThrowsError(try resolver.resolve(in: try missingAnchor.buildImage())) { error in
            guard case PatchfinderError.missingAnchor = error else {
                return XCTFail("expected missingAnchor, got \(error)")
            }
        }

        var badCQPrologue = SyntheticIOGPUKernel()
        badCQPrologue.corruptCQSubSp = true
        XCTAssertThrowsError(try resolver.resolve(in: try badCQPrologue.buildImage())) { error in
            guard case PatchfinderError.noCandidate = error else {
                return XCTFail("expected noCandidate, got \(error)")
            }
        }

        var badSizeFloor = SyntheticIOGPUKernel()
        badSizeFloor.omitDevNewResFloor = true
        XCTAssertThrowsError(try resolver.resolve(in: try badSizeFloor.buildImage())) { error in
            guard case PatchfinderError.noCandidate = error else {
                return XCTFail("expected noCandidate, got \(error)")
            }
        }

        var earlyRet = SyntheticIOGPUKernel()
        earlyRet.injectEarlyRetInNewRes = true
        XCTAssertThrowsError(try resolver.resolve(in: try earlyRet.buildImage())) { error in
            guard case PatchfinderError.noCandidate = error else {
                return XCTFail("expected noCandidate, got \(error)")
            }
        }

        var clobbersX23 = SyntheticIOGPUKernel()
        clobbersX23.clobberX23InNewRes = true
        XCTAssertThrowsError(try resolver.resolve(in: try clobbersX23.buildImage())) { error in
            guard case PatchfinderError.noCandidate = error else {
                return XCTFail("expected noCandidate, got \(error)")
            }
        }

        var tableDisagree = SyntheticIOGPUKernel()
        tableDisagree.corruptRestrictedSel0 = true
        XCTAssertThrowsError(try resolver.resolve(in: try tableDisagree.buildImage())) { error in
            guard case PatchfinderError.noCandidate = error else {
                return XCTFail("expected noCandidate, got \(error)")
            }
        }

        var partialPatch = SyntheticIOGPUKernel()
        partialPatch.prepatchRestrictedSubmitOnly = true
        XCTAssertThrowsError(try resolver.resolve(in: try partialPatch.buildImage())) { error in
            guard case PatchfinderError.noCandidate = error else {
                return XCTFail("expected noCandidate, got \(error)")
            }
        }

        var tinyCave = SyntheticIOGPUKernel(useFileset: true)
        tinyCave.shrinkKernelCaveToWords = 2344 // < 1024 + 41 + 1280 = 2345
        XCTAssertThrowsError(try resolver.resolve(in: try tinyCave.buildImage())) { error in
            guard case PatchfinderError.noCandidate = error else {
                return XCTFail("expected noCandidate, got \(error)")
            }
        }

        // Dirty cave atomic rejection
        var dirtyRaw = try SyntheticIOGPUKernel(useFileset: true).buildImage().data
        let cleanRecords = try resolver.resolve(in: BinaryImage(data: dirtyRaw))
        dirtyRaw[Int(cleanRecords[10].offset)] = 0x55
        XCTAssertThrowsError(try GuardedPatchApplier.apply(cleanRecords, to: BinaryImage(data: dirtyRaw)))
    }

    func testResolvesAppliesAndVerifiesDisjointnessWithAllFiveSiblingsOnReal22H390Kernelcache() throws {
        let rawKC = URL(
            fileURLWithPath: "/Users/tretrauit/Documents/code/firmware-research/22H390/22H390__iPhone11,6/kernelcache.release.iPhone11,2_4_6"
        )
        let fallbackKC = liter8PrivateFixtureRoot(from: #filePath)
            .appendingPathComponent("offsets/22H390/kernelcache.release.iphone11.bin")
        let kcURL = FileManager.default.fileExists(atPath: rawKC.path) ? rawKC : fallbackKC
        guard FileManager.default.fileExists(atPath: kcURL.path) else {
            throw XCTSkip("local 22H390 kernelcache is absent")
        }

        let image = try BinaryImage(contentsOf: kcURL)
        let resolver = KernelHybridIOGPUResolver()
        let records = try resolver.resolve(in: image)
        XCTAssertEqual(records.count, 50)

        let first = try GuardedPatchApplier.apply(records, to: image)
        XCTAssertTrue(first.dispositions.values.allSatisfy { $0 == .applied })

        let patched = BinaryImage(data: first.data)
        let reresolved = try resolver.resolve(in: patched)
        XCTAssertEqual(reresolved, records)
        let second = try GuardedPatchApplier.apply(reresolved, to: patched)
        XCTAssertEqual(second.data, first.data)
        XCTAssertTrue(second.dispositions.values.allSatisfy { $0 == .alreadyApplied })

        // Verify byte-range disjointness against all 5 sibling hybrid resolvers
        let siblings: [(String, [PatchRecord])] = [
            ("KernelHybridSysctlResolver", try KernelHybridSysctlResolver().resolve(in: image)),
            ("KernelHybridIOMFBResolver", try KernelHybridIOMFBResolver().resolve(in: image)),
            ("KernelHybridAKSPassthroughResolver", try KernelHybridAKSPassthroughResolver().resolve(in: image)),
            ("KernelHybridCoreCaptureResolver", try KernelHybridCoreCaptureResolver().resolve(in: image)),
            ("KernelHybridHIDEventResolver", try KernelHybridHIDEventResolver().resolve(in: image)),
        ]

        let iogpuBytes = Set(records.flatMap { rec in
            rec.offset..<(rec.offset + UInt64(rec.originalBytes.count))
        })
        for (siblingName, siblingRecords) in siblings {
            let siblingBytes = Set(siblingRecords.flatMap { rec in
                rec.offset..<(rec.offset + UInt64(rec.originalBytes.count))
            })
            XCTAssertTrue(
                iogpuBytes.isDisjoint(with: siblingBytes),
                "KernelHybridIOGPUResolver overlaps with \(siblingName)"
            )
        }

        // Verify combined application of all 6 hybrid resolvers succeeds atomically and idempotently
        let combined = records + siblings.flatMap(\.1)
        let combinedApplied = try GuardedPatchApplier.apply(combined, to: image)
        XCTAssertTrue(combinedApplied.dispositions.values.allSatisfy { $0 == .applied })
        let combinedAgain = try GuardedPatchApplier.apply(combined, to: BinaryImage(data: combinedApplied.data))
        XCTAssertEqual(combinedAgain.data, combinedApplied.data)
        XCTAssertTrue(records.allSatisfy { combinedAgain.dispositions[$0.id] == .alreadyApplied })
        XCTAssertEqual(try resolver.resolve(in: BinaryImage(data: combinedApplied.data)), records)
    }
}

private struct SyntheticIOGPUKernel {
    var useFileset = true
    var useChainedPointers = true
    var omitIOGPUFileset = false
    var includeNewResString = true
    var corruptCQSubSp = false
    var omitDevNewResFloor = false
    var injectEarlyRetInNewRes = false
    var clobberX23InNewRes = false
    var corruptRestrictedSel0 = false
    var prepatchRestrictedSubmitOnly = false
    var shrinkKernelCaveToWords: Int?

    // Memory map (non-overlapping within 0x50000 bytes)
    let textVM: UInt64 = 0xFFFF_FFF0_0700_0000
    let dataConstVM: UInt64 = 0xFFFF_FFF0_0780_0000
    let execVM: UInt64 = 0xFFFF_FFF0_0900_0000

    let newCQStrOff: UInt64 = 0x2000
    let newResStrOff: UInt64 = 0x2100
    let submitStrOff: UInt64 = 0x2200

    let entitledTableOffset: UInt64 = 0x10100
    let restrictedTableOffset: UInt64 = 0x10640 // entitledTableOffset + 56*24

    let extMethodOffset: UInt64 = 0x20040
    var extMethodHookOffset: UInt64 { extMethodOffset + 24 }
    let extMethodSuperOffset: UInt64 = 0x200C0

    let newCQOffset: UInt64 = 0x20200
    let newResOffset: UInt64 = 0x20400
    var newResEpilogueOffset: UInt64 { newResOffset + 36 }
    let submitOffset: UInt64 = 0x20600
    let newResWrapOffset: UInt64 = 0x20800
    let devNewResOffset: UInt64 = 0x20A00
    var devNewResSizeCheckOffset: UInt64 { devNewResOffset + 20 }
    let unusedStubOffset: UInt64 = 0x20C00

    let iogpuDecoyCaveOffset: UInt64 = 0x21000
    let kernelCaveOffset: UInt64 = 0x38000

    private func va(_ off: UInt64) -> UInt64 {
        if off < 0x10000 { return textVM + (off - 0x1000) }
        if off < 0x20000 { return dataConstVM + (off - 0x10000) }
        return execVM + (off - 0x20000)
    }

    func buildImage() throws -> BinaryImage {
        let totalSize = 0x50000
        var data = Data(count: totalSize)

        // Fill __TEXT_EXEC (0x20000..0x48000) with RET sleds BEFORE headers/caves/functions
        var fill: UInt64 = 0x20000
        while fill < 0x48000 {
            writeUInt32(ARM64.ret, at: fill, into: &data)
            fill += 4
        }

        if useFileset {
            let kHdr: UInt64 = 0x34000
            let gHdr: UInt64 = 0x34400
            let kName = "com.apple.kernel\0"
            let gName = omitIOGPUFileset ? "com.apple.other\0" : "com.apple.iokit.IOGPUFamily\0"
            let kFsSize = UInt32((32 + kName.utf8.count + 7) & ~7)
            let gFsSize = UInt32((32 + gName.utf8.count + 7) & ~7)

            writeUInt32(MachOLayout.magic64, at: 0, into: &data)
            writeUInt32(12, at: 12, into: &data) // MH_FILESET
            writeUInt32(5, at: 16, into: &data)
            writeUInt32(3 * 72 + kFsSize + gFsSize, at: 20, into: &data)
            writeSegment(name: "__TEXT", vmaddr: textVM, vmsize: 0xF000, fileoff: 0x1000, filesize: 0xF000, prot: 1, at: 32, into: &data)
            writeSegment(name: "__DATA_CONST", vmaddr: dataConstVM, vmsize: 0x10000, fileoff: 0x10000, filesize: 0x10000, prot: 3, at: 104, into: &data)
            writeSegment(name: "__TEXT_EXEC", vmaddr: execVM, vmsize: 0x28000, fileoff: 0x20000, filesize: 0x28000, prot: 5, at: 176, into: &data)

            let fs0: UInt64 = 248
            writeFilesetEntry(name: kName, cmdSize: kFsSize, innerHeader: kHdr, at: fs0, into: &data)
            writeFilesetEntry(name: gName, cmdSize: gFsSize, innerHeader: gHdr, at: fs0 + UInt64(kFsSize), into: &data)

            // Inner com.apple.kernel Mach-O at kHdr -> __TEXT_EXEC 0x38000..0x48000
            data.replaceSubrange(Int(kHdr)..<Int(kHdr + 32 + 72), with: Data(count: 32 + 72))
            writeUInt32(MachOLayout.magic64, at: kHdr, into: &data)
            writeUInt32(1, at: kHdr + 16, into: &data)
            writeUInt32(72, at: kHdr + 20, into: &data)
            writeSegment(name: "__TEXT_EXEC", vmaddr: va(kernelCaveOffset), vmsize: 0x10000, fileoff: kernelCaveOffset, filesize: 0x10000, prot: 5, at: kHdr + 32, into: &data)

            // Inner com.apple.iokit.IOGPUFamily Mach-O at gHdr -> __TEXT, __DATA_CONST, __TEXT_EXEC 0x20000..0x30000
            data.replaceSubrange(Int(gHdr)..<Int(gHdr + 32 + 3 * 72), with: Data(count: 32 + 3 * 72))
            writeUInt32(MachOLayout.magic64, at: gHdr, into: &data)
            writeUInt32(3, at: gHdr + 16, into: &data)
            writeUInt32(216, at: gHdr + 20, into: &data)
            writeSegment(name: "__TEXT", vmaddr: textVM, vmsize: 0xF000, fileoff: 0x1000, filesize: 0xF000, prot: 1, at: gHdr + 32, into: &data)
            writeSegment(name: "__DATA_CONST", vmaddr: dataConstVM, vmsize: 0x10000, fileoff: 0x10000, filesize: 0x10000, prot: 3, at: gHdr + 104, into: &data)
            writeSegment(name: "__TEXT_EXEC", vmaddr: execVM, vmsize: 0x10000, fileoff: 0x20000, filesize: 0x10000, prot: 5, at: gHdr + 176, into: &data)

            // Decoy larger zero run inside IOGPUFamily (must NOT be chosen)
            zeroCave(at: iogpuDecoyCaveOffset, words: 4500, into: &data)
            zeroCave(at: kernelCaveOffset, words: shrinkKernelCaveToWords ?? 3400, into: &data)
        } else {
            writeUInt32(MachOLayout.magic64, at: 0, into: &data)
            writeUInt32(3, at: 16, into: &data)
            writeUInt32(216, at: 20, into: &data)
            writeSegment(name: "__TEXT", vmaddr: textVM, vmsize: 0xF000, fileoff: 0x1000, filesize: 0xF000, prot: 1, at: 32, into: &data)
            writeSegment(name: "__DATA_CONST", vmaddr: dataConstVM, vmsize: 0x10000, fileoff: 0x10000, filesize: 0x10000, prot: 3, at: 104, into: &data)
            writeSegment(name: "__TEXT_EXEC", vmaddr: execVM, vmsize: 0x28000, fileoff: 0x20000, filesize: 0x28000, prot: 5, at: 176, into: &data)
            zeroCave(at: kernelCaveOffset, words: shrinkKernelCaveToWords ?? 3400, into: &data)
        }

        // Write debug string anchors in __TEXT
        writeCString(
            "static IOReturn IOGPUDeviceUserClient::s_new_command_queue(IOGPUDeviceUserClient *, void *, IOExternalMethodArguments *)",
            at: newCQStrOff,
            into: &data
        )
        if includeNewResString {
            writeCString(
                "static IOReturn IOGPUDeviceUserClient::s_new_resource(IOGPUDeviceUserClient *, void *, IOExternalMethodArguments *)",
                at: newResStrOff,
                into: &data
            )
        }
        writeCString(
            "static IOReturn IOGPUDeviceUserClient::s_submit_command_buffers(IOGPUDeviceUserClient *, void *, IOExternalMethodArguments *)",
            at: submitStrOff,
            into: &data
        )

        // externalMethod at extMethodOffset (0x20040)
        writeUInt32(ARM64.btiC, at: extMethodOffset, into: &data)
        writeUInt32(0x5280_5848, at: extMethodOffset + 4, into: &data)  // mov w8, #0x2c2
        writeUInt32(0x72BC_0008, at: extMethodOffset + 8, into: &data)  // movk w8, #0xe000, lsl #16
        writeUInt32(0x3944_0009, at: extMethodOffset + 12, into: &data) // ldrb w9, [x0, #0x100]
        writeUInt32(0x7100_053F, at: extMethodOffset + 16, into: &data) // cmp w9, #1
        writeUInt32(0x5400_0041, at: extMethodOffset + 20, into: &data) // b.ne +8
        writeUInt32(0x7100_DC3F, at: extMethodOffset + 24, into: &data) // cmp w1, #0x37  (HOOK SITE)
        let bhiDeltaWords = Int32((Int64(extMethodSuperOffset) - Int64(extMethodOffset + 28)) / 4)
        let bhiWord = 0x5400_0008 | (UInt32(bitPattern: bhiDeltaWords & 0x7_FFFF) << 5)
        writeUInt32(bhiWord, at: extMethodOffset + 28, into: &data)     // b.hi extMethodSuperOffset
        try writeAdrpAdd(reg: 10, at: extMethodOffset + 32, target: entitledTableOffset, into: &data)
        try writeAdrpAdd(reg: 10, at: extMethodOffset + 40, target: restrictedTableOffset, into: &data)
        writeUInt32(0xD65F_0FFF, at: extMethodOffset + 48, into: &data) // retab

        writeUInt32(ARM64.btiC, at: extMethodSuperOffset, into: &data)
        writeUInt32(ARM64.ret, at: extMethodSuperOffset + 4, into: &data)

        // s_new_command_queue at newCQOffset (0x20200)
        writeUInt32(ARM64.pacibsp, at: newCQOffset, into: &data)
        writeUInt32(corruptCQSubSp ? ARM64.nop : 0xD101_43FF, at: newCQOffset + 4, into: &data) // sub sp, sp, #0x50
        try writeAdrpAdd(reg: 9, at: newCQOffset + 8, target: newCQStrOff, into: &data)
        writeUInt32(0xD65F_0FFF, at: newCQOffset + 16, into: &data) // retab

        // s_new_resource at newResOffset (0x20400)
        writeUInt32(ARM64.pacibsp, at: newResOffset, into: &data)
        writeUInt32(0xD101_43FF, at: newResOffset + 4, into: &data)  // sub sp, sp, #0x50
        writeUInt32(0xAA02_03F7, at: newResOffset + 8, into: &data)  // mov x23, x2
        writeUInt32(clobberX23InNewRes ? 0xD280_0017 : ARM64.nop, at: newResOffset + 12, into: &data)
        writeUInt32(0x9101_82E4, at: newResOffset + 16, into: &data) // add x4, x23, #0x60
        // Note: wrap call at +36 is outside epilogue [newResOffset+20..+32]? Put add x4, x23, #0x60 + bl wrap BEFORE epilogue!
        let blWrapOff = newResOffset + 20
        try writeBL(at: blWrapOff, to: newResWrapOffset, into: &data)
        try writeAdrpAdd(reg: 8, at: newResOffset + 24, target: newResStrOff, into: &data)
        writeUInt32(injectEarlyRetInNewRes ? 0xD65F_0FFF : ARM64.nop, at: newResOffset + 32, into: &data)
        let epiHook = newResOffset + 36
        writeUInt32(0xAA13_03E0, at: epiHook, into: &data)          // mov x0, x19
        writeUInt32(0xA944_7BFD, at: epiHook + 4, into: &data)      // ldp x29, x30, [sp, #0x40]
        writeUInt32(0x9101_43FF, at: epiHook + 8, into: &data)      // add sp, sp, #0x50
        writeUInt32(0xD65F_0FFF, at: epiHook + 12, into: &data)     // retab

        // Wait: expose actual epilogue hook offset cleanly? Let's keep newResEpilogueOffset == epiHook (adjust computed prop above? Notice builder checks epiHook -> let's use newResOffset + 36!)

        // s_submit_command_buffers at submitOffset (0x20600)
        writeUInt32(ARM64.pacibsp, at: submitOffset, into: &data)
        writeUInt32(0xD101_83FF, at: submitOffset + 4, into: &data) // sub sp, sp, #0x60
        try writeAdrpAdd(reg: 8, at: submitOffset + 8, target: submitStrOff, into: &data)
        writeUInt32(0xD65F_0FFF, at: submitOffset + 16, into: &data) // retab

        // new_resource wrapper at newResWrapOffset (0x20800)
        writeUInt32(ARM64.pacibsp, at: newResWrapOffset, into: &data)
        try writeBL(at: newResWrapOffset + 4, to: devNewResOffset, into: &data)
        writeUInt32(0xD65F_0FFF, at: newResWrapOffset + 8, into: &data)

        // IOGPUDevice::new_resource at devNewResOffset (0x20A00)
        writeUInt32(ARM64.pacibsp, at: devNewResOffset, into: &data)
        writeUInt32(0xF101_607F, at: devNewResOffset + 4, into: &data)  // cmp x3, #0x58
        writeUInt32(0xB940_0088, at: devNewResOffset + 8, into: &data)  // ldr w8, [x4]
        writeUInt32(0xF940_2400, at: devNewResOffset + 12, into: &data) // ldr x0, [x0, #0x48]
        writeUInt32(0xB942_3409, at: devNewResOffset + 16, into: &data) // ldr w9, [x0, #0x234]
        writeUInt32(omitDevNewResFloor ? ARM64.nop : 0x9101_4129, at: devNewResOffset + 20, into: &data) // add x9, x9, #0x50
        writeUInt32(0xEB08_013F, at: devNewResOffset + 24, into: &data) // cmp x9, x8
        writeUInt32(0x5400_0048, at: devNewResOffset + 28, into: &data) // b.hi +8
        writeUInt32(0xD65F_0FFF, at: devNewResOffset + 32, into: &data)

        // Unused generic stub at unusedStubOffset
        writeUInt32(ARM64.pacibsp, at: unusedStubOffset, into: &data)
        writeUInt32(0xD65F_0FFF, at: unusedStubOffset + 4, into: &data)

        // Populate entitled (56) and restricted (56) dispatch tables
        for (tblIdx, base) in [entitledTableOffset, restrictedTableOffset].enumerated() {
            for sel in UInt64(0)..<56 {
                let off = base + sel * 24
                var fnOff = unusedStubOffset
                var si: UInt32 = 0
                var bi: UInt32 = 0
                var so: UInt32 = 0
                var bo: UInt32 = 0

                if sel == 0, tblIdx == 1, corruptRestrictedSel0 {
                    fnOff = newCQOffset // deliberately disagree on sel 0!
                } else if sel == 6 {
                    bi = 0x10; bo = 0xFFFF_FFFF
                } else if sel == 7 {
                    fnOff = newCQOffset; bi = 0x408; bo = 0x10
                } else if sel == 9 {
                    fnOff = newResOffset; bi = 0xFFFF_FFFF; bo = 0xFFFF_FFFF
                } else if sel == 26 {
                    fnOff = submitOffset; si = 4; bi = 0xFFFF_FFFF
                    so = (tblIdx == 1 && prepatchRestrictedSubmitOnly) ? 1 : 0
                }

                let rawFn: UInt64 = useChainedPointers ? ((1 << 63) | fnOff) : va(fnOff)
                writeUInt64(rawFn, at: off, into: &data)
                writeUInt32(si, at: off + 8, into: &data)
                writeUInt32(bi, at: off + 12, into: &data)
                writeUInt32(so, at: off + 16, into: &data)
                writeUInt32(bo, at: off + 20, into: &data)
            }
        }

        return BinaryImage(data: data)
    }

    private func writeFilesetEntry(name: String, cmdSize: UInt32, innerHeader: UInt64, at offset: UInt64, into data: inout Data) {
        writeUInt32(0x8000_0035, at: offset, into: &data)
        writeUInt32(cmdSize, at: offset + 4, into: &data)
        writeUInt64(va(innerHeader), at: offset + 8, into: &data)
        writeUInt64(innerHeader, at: offset + 16, into: &data)
        writeUInt32(32, at: offset + 24, into: &data)
        writeCString(name, at: offset + 32, into: &data)
    }

    private func writeSegment(
        name: String, vmaddr: UInt64, vmsize: UInt64, fileoff: UInt64, filesize: UInt64,
        prot: UInt32, at offset: UInt64, into data: inout Data
    ) {
        data.replaceSubrange(Int(offset)..<Int(offset + 72), with: Data(count: 72))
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
    }

    private func zeroCave(at start: UInt64, words: Int, into data: inout Data) {
        for i in 0..<words {
            writeUInt32(0, at: start + UInt64(i * 4), into: &data)
        }
    }

    private func writeAdrpAdd(reg: UInt32, at offset: UInt64, target: UInt64, into data: inout Data) throws {
        let adrp = try XCTUnwrap(ARM64.encodeADRP(register: reg, instructionOffset: va(offset), target: va(target)))
        let add = try XCTUnwrap(ARM64.encodeAddImmediate(destination: reg, source: reg, immediate: UInt32(va(target) & 0xFFF)))
        writeUInt32(adrp, at: offset, into: &data)
        writeUInt32(add, at: offset + 4, into: &data)
    }

    private func writeBL(at offset: UInt64, to target: UInt64, into data: inout Data) throws {
        let bl = try XCTUnwrap(ARM64.encodeDirectBranch(link: true, instructionOffset: va(offset), target: va(target)))
        writeUInt32(bl, at: offset, into: &data)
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
