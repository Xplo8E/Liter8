import XCTest
@testable import Liter8Core

final class KernelHybridIOMFBResolverTests: XCTestCase {
    func testResolvesAppliesAndReResolvesIdempotentlyWithChainedPointerDispatch() throws {
        let builder = SyntheticIOMFBKernel(useChainedPointer: true)
        let image = try builder.buildImage()
        let resolver = KernelHybridIOMFBResolver()

        let records = try resolver.resolve(in: image)
        XCTAssertEqual(records.count, 21)
        XCTAssertEqual(records[0].id, "kernel.hybrid-iomfb.swap-end-dispatch-size")
        XCTAssertEqual(records[0].offset, builder.dispatchEntryOffset + 12)
        XCTAssertEqual(records[0].originalBytes, Data([0x14, 0x05, 0x00, 0x00]))
        XCTAssertEqual(records[0].replacementBytes, Data([0xFF, 0xFF, 0xFF, 0xFF]))

        for idx in 0..<19 {
            XCTAssertEqual(records[1 + idx].id, "kernel.hybrid-iomfb.swap-end-shim.\(idx)")
            XCTAssertEqual(records[1 + idx].originalBytes, Data([0, 0, 0, 0]))
        }
        XCTAssertEqual(records[20].id, "kernel.hybrid-iomfb.swap-end-entry")
        XCTAssertEqual(records[20].offset, builder.handlerOffset + 4)
        XCTAssertEqual(records[20].originalBytes, Data([0xF6, 0x57, 0xBD, 0xA9])) // stp x22, x21, [sp, #-0x30]!

        // Verify all records have unique, non-overlapping 4-byte offsets
        XCTAssertEqual(Set(records.map(\.offset)).count, 21)

        // Verify cave selection respects 256-word head slack inside the longest zero run
        let expectedCave = builder.longCaveOffset + 256 * 4
        XCTAssertEqual(records[1].offset, expectedCave)

        // Verify key shim instructions
        let shimWords = (0..<19).map { idx -> UInt32 in
            records[1 + idx].replacementBytes.withUnsafeBytes { UInt32(littleEndian: $0.loadUnaligned(as: UInt32.self)) }
        }
        XCTAssertEqual(shimWords[0], 0xF940_1848) // ldr x8, [x2, #0x30]
        XCTAssertEqual(shimWords[1], 0xB400_0208) // cbz x8, +16 (-> [17])
        XCTAssertEqual(shimWords[2], 0xB940_3849) // ldr w9, [x2, #0x38]
        XCTAssertEqual(shimWords[3], 0x711B_813F) // cmp w9, #0x6e0
        XCTAssertEqual(shimWords[4], 0x5400_01A1) // b.ne +13 (-> [17])
        XCTAssertEqual(shimWords[5], 0x394F_C90A) // ldrb w10, [x8, #0x3f2]
        XCTAssertEqual(shimWords[13], 0x390F_C10A) // strb w10, [x8, #0x3f0]
        XCTAssertEqual(shimWords[14], 0xB905_0D0B) // str w11, [x8, #0x50c]
        XCTAssertEqual(shimWords[15], 0x5280_A289) // mov w9, #0x514
        XCTAssertEqual(shimWords[16], 0xB900_3849) // str w9, [x2, #0x38]
        XCTAssertEqual(shimWords[17], 0xA9BD_57F6) // displaced stp x22, x21, [sp, #-0x30]!

        // Apply all 21 records
        let first = try GuardedPatchApplier.apply(records, to: image)
        XCTAssertTrue(first.dispositions.values.allSatisfy { $0 == .applied })

        let patchedImage = BinaryImage(data: first.data)
        let entryBranch = try patchedImage.readUInt32(at: builder.handlerOffset + 4)
        XCTAssertEqual(
            ARM64.directBranchTarget(instruction: entryBranch, at: builder.handlerOffset + 4),
            expectedCave
        )
        let returnBranch = try patchedImage.readUInt32(at: expectedCave + 18 * 4)
        XCTAssertEqual(
            ARM64.directBranchTarget(instruction: returnBranch, at: expectedCave + 18 * 4),
            builder.handlerOffset + 8
        )

        // Idempotent re-resolve & re-apply
        let secondRecords = try resolver.resolve(in: patchedImage)
        XCTAssertEqual(secondRecords, records)

        let second = try GuardedPatchApplier.apply(secondRecords, to: patchedImage)
        XCTAssertEqual(second.data, first.data)
        XCTAssertTrue(second.dispositions.values.allSatisfy { $0 == .alreadyApplied })
    }

    func testResolvesPlainVirtualAddressDispatchAndFilesetKernelCave() throws {
        let builder = SyntheticIOMFBKernel(useChainedPointer: false, useFileset: true)
        let image = try builder.buildImage()

        let records = try KernelHybridIOMFBResolver().resolve(in: image)
        XCTAssertEqual(records.count, 21)
        // Must pick com.apple.kernel's __TEXT_EXEC cave even though a larger zero run sits in kext __TEXT_EXEC
        XCTAssertEqual(records[1].offset, builder.filesetKernelCaveOffset + 256 * 4)

        let applied = try GuardedPatchApplier.apply(records, to: image)
        XCTAssertTrue(applied.dispositions.values.allSatisfy { $0 == .applied })
    }

    func testFailsClosedOnMissingAnchorAndInvalidDispatchOrHandler() throws {
        let resolver = KernelHybridIOMFBResolver()

        var missingEntitlement = SyntheticIOMFBKernel()
        missingEntitlement.includeEntitlementString = false
        XCTAssertThrowsError(try resolver.resolve(in: try missingEntitlement.buildImage())) { error in
            guard case PatchfinderError.missingAnchor = error else {
                return XCTFail("expected missingAnchor, got \(error)")
            }
        }

        var badPrologue = SyntheticIOMFBKernel()
        badPrologue.corruptPacibsp = true
        XCTAssertThrowsError(try resolver.resolve(in: try badPrologue.buildImage())) { error in
            guard case PatchfinderError.noCandidate = error else {
                return XCTFail("expected noCandidate, got \(error)")
            }
        }

        var missingPattern = SyntheticIOMFBKernel()
        missingPattern.omitGainMapFlagCheck = true
        XCTAssertThrowsError(try resolver.resolve(in: try missingPattern.buildImage())) { error in
            guard case PatchfinderError.noCandidate = error else {
                return XCTFail("expected noCandidate, got \(error)")
            }
        }

        var missingAdrp = SyntheticIOMFBKernel()
        missingAdrp.omitEntitlementRef = true
        XCTAssertThrowsError(try resolver.resolve(in: try missingAdrp.buildImage())) { error in
            guard case PatchfinderError.noCandidate = error else {
                return XCTFail("expected noCandidate, got \(error)")
            }
        }

        var duplicateDispatch = SyntheticIOMFBKernel()
        duplicateDispatch.duplicateDispatchEntry = true
        XCTAssertThrowsError(try resolver.resolve(in: try duplicateDispatch.buildImage())) { error in
            guard case PatchfinderError.ambiguousCandidate = error else {
                return XCTFail("expected ambiguousCandidate, got \(error)")
            }
        }

        var inconsistentState = SyntheticIOMFBKernel()
        inconsistentState.overrideDispatchSize = 0xFFFF_FFFF
        XCTAssertThrowsError(try resolver.resolve(in: try inconsistentState.buildImage())) { error in
            guard case PatchfinderError.noCandidate = error else {
                return XCTFail("expected noCandidate, got \(error)")
            }
        }

        var smallCave = SyntheticIOMFBKernel()
        smallCave.shrinkCaveToWords = 400 // < 256 + 19 + 128 = 403
        XCTAssertThrowsError(try resolver.resolve(in: try smallCave.buildImage())) { error in
            guard case PatchfinderError.noCandidate = error else {
                return XCTFail("expected noCandidate, got \(error)")
            }
        }
    }

    func testGuardedPatchApplierRejectsDirtyCaveAtomically() throws {
        let builder = SyntheticIOMFBKernel(useChainedPointer: true)
        var raw = try builder.buildImage().data
        let cleanImage = BinaryImage(data: raw)
        let records = try KernelHybridIOMFBResolver().resolve(in: cleanImage)

        // Corrupt 1 word inside the resolved shim cave before applying
        let dirtyOffset = Int(records[5].offset)
        raw[dirtyOffset] = 0xAA
        let dirtyImage = BinaryImage(data: raw)

        XCTAssertThrowsError(try GuardedPatchApplier.apply(records, to: dirtyImage))
    }

    func testResolvesAndAppliesIdempotentlyOnReal22H390Kernelcache() throws {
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
        let resolver = KernelHybridIOMFBResolver()
        let records = try resolver.resolve(in: image)
        XCTAssertEqual(records.count, 21)
        XCTAssertEqual(records[0].id, "kernel.hybrid-iomfb.swap-end-dispatch-size")
        XCTAssertEqual(records[20].id, "kernel.hybrid-iomfb.swap-end-entry")

        let first = try GuardedPatchApplier.apply(records, to: image)
        XCTAssertTrue(first.dispositions.values.allSatisfy { $0 == .applied })

        let patched = BinaryImage(data: first.data)
        let secondResolve = try resolver.resolve(in: patched)
        XCTAssertEqual(secondResolve, records)

        let second = try GuardedPatchApplier.apply(secondResolve, to: patched)
        XCTAssertEqual(second.data, first.data)
        XCTAssertTrue(second.dispositions.values.allSatisfy { $0 == .alreadyApplied })
    }
}

private struct SyntheticIOMFBKernel {
    var useChainedPointer = true
    var useFileset = false
    var includeEntitlementString = true
    var corruptPacibsp = false
    var omitGainMapFlagCheck = false
    var omitEntitlementRef = false
    var duplicateDispatchEntry = false
    var overrideDispatchSize: UInt32?
    var shrinkCaveToWords: Int?

    let entitlementOffset: UInt64 = 0x2200
    let dispatchEntryOffset: UInt64 = 0x10100
    let handlerOffset: UInt64 = 0x20100
    let shortCaveOffset: UInt64 = 0x21000
    let longCaveOffset: UInt64 = 0x22000
    let filesetKernelCaveOffset: UInt64 = 0x28000

    func buildImage() throws -> BinaryImage {
        let totalSize = 0x40000
        var data = Data(count: totalSize)

        let textVM: UInt64 = 0xFFFF_FFF0_0700_0000
        let dataConstVM: UInt64 = 0xFFFF_FFF0_0780_0000
        let execVM: UInt64 = 0xFFFF_FFF0_0900_0000

        func va(_ off: UInt64) -> UInt64 {
            if off < 0x10000 { return textVM + (off - 0x1000) }
            if off < 0x20000 { return dataConstVM + (off - 0x10000) }
            return execVM + (off - 0x20000)
        }

        // Fill non-cave __TEXT_EXEC with RET sleds (0xD65F03C0) BEFORE writing headers/handlers/caves
        var p: UInt64 = 0x20000
        while p < 0x30000 {
            writeUInt32(ARM64.ret, at: p, into: &data)
            p += 4
        }

        if useFileset {
            // MH_FILESET (filetype=12) with 3 outer __TEXT/__DATA_CONST/__TEXT_EXEC segments + 1 LC_FILESET_ENTRY "com.apple.kernel"
            // Inner Mach-O header sits at filesetKernelHeaderOff = 0x24000 with inner __TEXT_EXEC covering 0x28000..0x2C000
            let innerHdrOff: UInt64 = 0x24000
            let nameStr = "com.apple.kernel\0"
            let filesetCmdSize = UInt32((32 + nameStr.utf8.count + 7) & ~7)
            writeUInt32(MachOLayout.magic64, at: 0, into: &data)
            writeUInt32(12, at: 12, into: &data) // MH_FILESET
            writeUInt32(4, at: 16, into: &data)
            writeUInt32(3 * 72 + filesetCmdSize, at: 20, into: &data)
            writeSegment(name: "__TEXT", vmaddr: textVM, vmsize: 0xF000, fileoff: 0x1000, filesize: 0xF000, prot: 1, at: 32, into: &data)
            writeSegment(name: "__DATA_CONST", vmaddr: dataConstVM, vmsize: 0x10000, fileoff: 0x10000, filesize: 0x10000, prot: 3, at: 104, into: &data)
            writeSegment(name: "__TEXT_EXEC", vmaddr: execVM, vmsize: 0x10000, fileoff: 0x20000, filesize: 0x10000, prot: 5, at: 176, into: &data)
            let fsOff: UInt64 = 248
            writeUInt32(0x8000_0035, at: fsOff, into: &data)
            writeUInt32(filesetCmdSize, at: fsOff + 4, into: &data)
            writeUInt64(va(innerHdrOff), at: fsOff + 8, into: &data)
            writeUInt64(innerHdrOff, at: fsOff + 16, into: &data)
            writeUInt32(32, at: fsOff + 24, into: &data)
            writeCString("com.apple.kernel", at: fsOff + 32, into: &data)

            // Inner com.apple.kernel Mach-O at 0x24000 with inner __TEXT_EXEC covering 0x28000..0x29400
            data.replaceSubrange(Int(innerHdrOff)..<Int(innerHdrOff + 32), with: Data(count: 32))
            writeUInt32(MachOLayout.magic64, at: innerHdrOff, into: &data)
            writeUInt32(1, at: innerHdrOff + 16, into: &data)
            writeUInt32(72, at: innerHdrOff + 20, into: &data)
            writeSegment(name: "__TEXT_EXEC", vmaddr: va(filesetKernelCaveOffset), vmsize: 0x1400, fileoff: filesetKernelCaveOffset, filesize: 0x1400, prot: 5, at: innerHdrOff + 32, into: &data)
        } else {
            writeUInt32(MachOLayout.magic64, at: 0, into: &data)
            writeUInt32(3, at: 16, into: &data)
            writeUInt32(216, at: 20, into: &data)
            writeSegment(name: "__TEXT", vmaddr: textVM, vmsize: 0xF000, fileoff: 0x1000, filesize: 0xF000, prot: 1, at: 32, into: &data)
            writeSegment(name: "__DATA_CONST", vmaddr: dataConstVM, vmsize: 0x10000, fileoff: 0x10000, filesize: 0x10000, prot: 3, at: 104, into: &data)
            writeSegment(name: "__TEXT_EXEC", vmaddr: execVM, vmsize: 0x10000, fileoff: 0x20000, filesize: 0x10000, prot: 5, at: 176, into: &data)
        }

        func zeroCave(at start: UInt64, words: Int) {
            for i in 0..<words {
                writeUInt32(0, at: start + UInt64(i * 4), into: &data)
            }
        }

        if let small = shrinkCaveToWords {
            zeroCave(at: longCaveOffset, words: small)
        } else {
            // Short zero cave (410 words) vs long zero cave (600 words)
            zeroCave(at: shortCaveOffset, words: 410)
            zeroCave(at: longCaveOffset, words: 600)
            if useFileset {
                zeroCave(at: filesetKernelCaveOffset, words: 450)
            }
        }

        if includeEntitlementString {
            writeCString("com.apple.private.gain-map-access", at: entitlementOffset, into: &data)
        }

        // Write s_swap_end handler at handlerOffset
        writeUInt32(corruptPacibsp ? ARM64.nop : ARM64.pacibsp, at: handlerOffset, into: &data)
        writeUInt32(0xA9BD_57F6, at: handlerOffset + 4, into: &data) // stp x22, x21, [sp, #-0x30]!
        writeUInt32(0xF940_1853, at: handlerOffset + 8, into: &data) // ldr x19, [x2, #0x30]
        writeUInt32(omitGainMapFlagCheck ? ARM64.nop : 0x394F_C268, at: handlerOffset + 12, into: &data) // ldrb w8, [x19, #0x3f0]
        writeUInt32(0x7100_051F, at: handlerOffset + 16, into: &data) // cmp w8, #1
        writeUInt32(0xB940_3AA2, at: handlerOffset + 20, into: &data) // ldr w2, [x21, #0x38]
        if !omitEntitlementRef {
            let adrp = try XCTUnwrap(ARM64.encodeADRP(register: 1, instructionOffset: va(handlerOffset + 24), target: va(entitlementOffset)))
            let add = try XCTUnwrap(ARM64.encodeAddImmediate(destination: 1, source: 1, immediate: UInt32(va(entitlementOffset) & 0xFFF)))
            writeUInt32(adrp, at: handlerOffset + 24, into: &data)
            writeUInt32(add, at: handlerOffset + 28, into: &data)
        }
        writeUInt32(ARM64.ret, at: handlerOffset + 32, into: &data)

        // Write IOExternalMethodDispatch entry at dispatchEntryOffset
        let rawFn: UInt64 = useChainedPointer ? ((1 << 63) | handlerOffset) : va(handlerOffset)
        writeUInt64(rawFn, at: dispatchEntryOffset, into: &data)
        writeUInt32(0, at: dispatchEntryOffset + 8, into: &data)
        writeUInt32(overrideDispatchSize ?? 0x514, at: dispatchEntryOffset + 12, into: &data)
        writeUInt32(0, at: dispatchEntryOffset + 16, into: &data)
        writeUInt32(0, at: dispatchEntryOffset + 20, into: &data)

        if duplicateDispatchEntry {
            let dupOff = dispatchEntryOffset + 0x100
            writeUInt64(rawFn, at: dupOff, into: &data)
            writeUInt32(0, at: dupOff + 8, into: &data)
            writeUInt32(0x514, at: dupOff + 12, into: &data)
            writeUInt32(0, at: dupOff + 16, into: &data)
            writeUInt32(0, at: dupOff + 20, into: &data)
        }

        return BinaryImage(data: data)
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
