import XCTest
@testable import Liter8Core

final class KernelHybridSysctlResolverTests: XCTestCase {
    func testResolvesAppliesAndReResolvesIdempotentlyOnSyntheticKernel() throws {
        let builder = SyntheticSysctlKernel()
        let image = try builder.buildImage()
        let resolver = KernelHybridSysctlResolver()

        let records = try resolver.resolve(in: image)
        XCTAssertEqual(records.count, 46)

        let shimRecords = records.dropLast()
        let hookRecord = try XCTUnwrap(records.last)
        XCTAssertEqual(hookRecord.id, "kernel.hybrid-sysctl.lockdown-mode-alias.hook")
        XCTAssertEqual(hookRecord.offset, builder.blStrlenOffset)

        // Cave must land at head+0x100 inside the zero run (leaving tail slack free).
        let expectedCave = builder.zeroRunStart + 0x100
        XCTAssertEqual(shimRecords.first?.offset, expectedCave)
        XCTAssertEqual(shimRecords.last?.offset, expectedCave + 44 * 4)

        // Verify all records have distinct, non-overlapping offsets.
        XCTAssertEqual(Set(records.map(\.offset)).count, 46)

        let applied = try GuardedPatchApplier.apply(records, to: image)
        XCTAssertEqual(applied.dispositions[hookRecord.id], .applied)
        XCTAssertEqual(applied.dispositions["kernel.hybrid-sysctl.lockdown-mode-alias.shim.0"], .applied)

        // Re-resolving and re-applying on the already-patched image is idempotent.
        let patchedImage = BinaryImage(data: applied.data)
        let reresolved = try resolver.resolve(in: patchedImage)
        XCTAssertEqual(reresolved, records)
        let reapplied = try GuardedPatchApplier.apply(reresolved, to: patchedImage)
        XCTAssertEqual(reapplied.data, applied.data)
        XCTAssertEqual(reapplied.dispositions[hookRecord.id], .alreadyApplied)
        XCTAssertEqual(reapplied.dispositions["kernel.hybrid-sysctl.lockdown-mode-alias.shim.0"], .alreadyApplied)
    }

    func testResolvesWithUnchainedVirtualPointers() throws {
        var builder = SyntheticSysctlKernel()
        builder.useChainedPointers = false
        let image = try builder.buildImage()
        let records = try KernelHybridSysctlResolver().resolve(in: image)
        XCTAssertEqual(records.count, 46)
        XCTAssertEqual(records.last?.offset, builder.blStrlenOffset)
    }

    func testFailsClosedOnMissingOrIncompatibleAnchors() throws {
        let resolver = KernelHybridSysctlResolver()

        var missingBase = SyntheticSysctlKernel()
        missingBase.includeLockdownModeState = false
        XCTAssertThrowsError(try resolver.resolve(in: try missingBase.buildImage())) { error in
            guard case PatchfinderError.missingAnchor = error else {
                return XCTFail("expected missingAnchor, got \(error)")
            }
        }

        // Kernel that already exports lockdown_mode_state_public must fail closed.
        var alreadyPublic = SyntheticSysctlKernel()
        alreadyPublic.includeLockdownModeStatePublic = true
        XCTAssertThrowsError(try resolver.resolve(in: try alreadyPublic.buildImage())) { error in
            guard case PatchfinderError.noCandidate = error else {
                return XCTFail("expected noCandidate, got \(error)")
            }
        }

        var missingName2OID = SyntheticSysctlKernel()
        missingName2OID.includeName2OIDString = false
        XCTAssertThrowsError(try resolver.resolve(in: try missingName2OID.buildImage())) { error in
            guard case PatchfinderError.missingAnchor = error else {
                return XCTFail("expected missingAnchor, got \(error)")
            }
        }

        var duplicateOID = SyntheticSysctlKernel()
        duplicateOID.duplicateName2OIDOid = true
        XCTAssertThrowsError(try resolver.resolve(in: try duplicateOID.buildImage())) { error in
            guard case PatchfinderError.ambiguousCandidate = error else {
                return XCTFail("expected ambiguousCandidate, got \(error)")
            }
        }

        var insufficientCave = SyntheticSysctlKernel()
        insufficientCave.zeroRunWords = 100 // < headSlack (64) + shim (45) + tailReserve (128)
        XCTAssertThrowsError(try resolver.resolve(in: try insufficientCave.buildImage())) { error in
            guard case PatchfinderError.noCandidate = error else {
                return XCTFail("expected noCandidate, got \(error)")
            }
        }

        var claimedCave = SyntheticSysctlKernel()
        claimedCave.claimCaveWithBranch = true
        XCTAssertThrowsError(try resolver.resolve(in: try claimedCave.buildImage())) { error in
            guard case PatchfinderError.noCandidate = error else {
                return XCTFail("expected noCandidate, got \(error)")
            }
        }
    }

    func testRejectsCorruptedAlreadyAppliedShimAndDamagedPreimage() throws {
        let builder = SyntheticSysctlKernel()
        let image = try builder.buildImage()
        let resolver = KernelHybridSysctlResolver()
        let records = try resolver.resolve(in: image)

        // Damaged preimage at bl site is rejected by GuardedPatchApplier.
        var corruptedClean = image.data
        corruptedClean[Int(builder.blStrlenOffset)] ^= 0x01
        XCTAssertThrowsError(
            try GuardedPatchApplier.apply(records, to: BinaryImage(data: corruptedClean))
        ) { error in
            guard case PatchfinderError.preimageMismatch(let id, _, _, _) = error else {
                return XCTFail("expected preimageMismatch, got \(error)")
            }
            XCTAssertEqual(id, "kernel.hybrid-sysctl.lockdown-mode-alias.hook")
        }

        // Corrupted already-applied shim word must fail re-resolution.
        var corruptedShim = try GuardedPatchApplier.apply(records, to: image).data
        let shimWord10 = Int(builder.zeroRunStart + 0x100 + 10 * 4)
        corruptedShim[shimWord10] ^= 0xFF
        XCTAssertThrowsError(try resolver.resolve(in: BinaryImage(data: corruptedShim))) { error in
            guard case PatchfinderError.noCandidate = error else {
                return XCTFail("expected noCandidate, got \(error)")
            }
        }
    }

    func testFixtureManifestDispatchSupportsHybridSysctlResolver() throws {
        let builder = SyntheticSysctlKernel()
        let image = try builder.buildImage()
        let records = try KernelHybridSysctlResolver().resolve(in: image)
        let applied = try GuardedPatchApplier.apply(records, to: image)

        let url = FileManager.default.temporaryDirectory
            .appendingPathComponent("liter8-hybrid-sysctl-\(UUID().uuidString).bin")
        try image.data.write(to: url)
        defer { try? FileManager.default.removeItem(at: url) }

        let manifest = FixtureManifest(
            resolver: KernelHybridSysctlResolver.name,
            target: .init(device: "iPhone11,6", board: "d331pap", build: "22H390", component: "kernelcache"),
            expectedSize: image.count,
            sha256: FixtureManifest.digest(of: image.data),
            expectedPatches: records.map {
                .init(
                    id: $0.id,
                    offset: $0.offset,
                    originalBytes: $0.originalBytes.hexadecimalString,
                    replacementBytes: $0.replacementBytes.hexadecimalString
                )
            },
            expectedOutputSHA256: FixtureManifest.digest(of: applied.data)
        )
        let verified = try manifest.verify(binaryAt: url)
        XCTAssertEqual(verified.count, 46)
    }
}

private struct SyntheticSysctlKernel {
    var includeLockdownModeState = true
    var includeLockdownModeStatePublic = false
    var includeName2OIDString = true
    var duplicateName2OIDOid = false
    var useChainedPointers = true
    var zeroRunWords: UInt64 = 320
    var claimCaveWithBranch = false

    let baseVA: UInt64 = 0xFFFF_FFF0_0700_4000
    let textExecOffset: UInt64 = 0x4000
    let textExecSize: UInt64 = 0x4000
    let dataConstOffset: UInt64 = 0x8000
    let dataConstSize: UInt64 = 0x1000
    let zeroRunStart: UInt64 = 0x5000
    let strlenOffset: UInt64 = 0x4300
    let handlerOffset: UInt64 = 0x4100
    let name2oidOffset: UInt64 = 0x4200
    let blStrlenOffset: UInt64 = 0x4224

    func buildImage() throws -> BinaryImage {
        var data = Data(count: 0x9000)

        // Mach-O 64 header: 3 LC_SEGMENT_64 commands (__TEXT, __TEXT_EXEC, __DATA_CONST).
        writeUInt32(0xFEED_FACF, at: 0, into: &data)
        writeUInt32(0x0100_000C, at: 4, into: &data) // CPU_TYPE_ARM64
        writeUInt32(0x0000_0002, at: 8, into: &data) // ARM64E
        writeUInt32(0x0000_0002, at: 12, into: &data) // MH_EXECUTE
        writeUInt32(3, at: 16, into: &data) // ncmds
        writeUInt32(3 * 72, at: 20, into: &data) // sizeofcmds

        writeSegment(name: "__TEXT", vmaddr: baseVA, vmsize: 0x4000, fileoff: 0, filesize: 0x4000, prot: 1, at: 32, into: &data)
        writeSegment(name: "__TEXT_EXEC", vmaddr: baseVA + textExecOffset, vmsize: textExecSize, fileoff: textExecOffset, filesize: textExecSize, prot: 5, at: 32 + 72, into: &data)
        writeSegment(name: "__DATA_CONST", vmaddr: baseVA + dataConstOffset, vmsize: dataConstSize, fileoff: dataConstOffset, filesize: dataConstSize, prot: 3, at: 32 + 144, into: &data)

        // Pre-fill __TEXT_EXEC with NOPs so only the explicit zero run is zero-filled.
        var fill = textExecOffset
        while fill + 4 <= textExecOffset + textExecSize {
            writeUInt32(0xD503_201F, at: fill, into: &data)
            fill += 4
        }
        // Carve the zero run at zeroRunStart.
        for i in 0..<zeroRunWords {
            writeUInt32(0, at: zeroRunStart + i * 4, into: &data)
        }

        // Strings in __TEXT.
        let name2oidStrOffset: UInt64 = 0x1100
        if includeName2OIDString {
            writeCString("name2oid", at: name2oidStrOffset, into: &data)
        }
        if includeLockdownModeState {
            writeCString("lockdown_mode_state", at: 0x1200, into: &data)
        }
        if includeLockdownModeStatePublic {
            writeCString("lockdown_mode_state_public", at: 0x1300, into: &data)
        }

        // sysctl_oid entry in __DATA_CONST (oid_name at +0, oid_handler at +8).
        let namePtr: UInt64 = useChainedPointers
            ? (0x0010_0000_0000_0000 | name2oidStrOffset)
            : (baseVA + name2oidStrOffset)
        let handlerPtr: UInt64 = useChainedPointers
            ? (0x8010_0E2E_0000_0000 | handlerOffset)
            : (baseVA + handlerOffset)
        writeUInt64(namePtr, at: dataConstOffset + 0x100, into: &data)
        writeUInt64(handlerPtr, at: dataConstOffset + 0x108, into: &data)
        if duplicateName2OIDOid {
            writeUInt64(namePtr, at: dataConstOffset + 0x200, into: &data)
            writeUInt64(handlerPtr, at: dataConstOffset + 0x208, into: &data)
        }

        // sysctl_sysctl_name2oid at handlerOffset (0x4100).
        var c = handlerOffset
        emit(0xD503_237F, at: &c, into: &data) // pacibsp
        emit(0xAA14_03E0, at: &c, into: &data) // mov x0, x20
        guard let blName2OID = ARM64.encodeDirectBranch(link: true, instructionOffset: c, target: name2oidOffset) else {
            throw PatchfinderError.invalidFixture("bl name2oid encode failed")
        }
        emit(blName2OID, at: &c, into: &data)
        emit(0xD65F_0FFF, at: &c, into: &data) // retab

        // Optional branch claiming the cave to verify unclaimed-cave guard.
        if claimCaveWithBranch {
            let caveStart = zeroRunStart + 0x100
            guard let claimBranch = ARM64.encodeDirectBranch(link: false, instructionOffset: c, target: caveStart + 8) else {
                throw PatchfinderError.invalidFixture("claim branch encode failed")
            }
            emit(claimBranch, at: &c, into: &data)
        }

        // name2oid at name2oidOffset (0x4200).
        c = name2oidOffset
        emit(0x3940_0008, at: &c, into: &data) // +0x00: ldrb w8, [x0]
        emit(0x3400_0208, at: &c, into: &data) // +0x04: cbz  w8, +0x40
        emit(0xD503_237F, at: &c, into: &data) // +0x08: pacibsp
        emit(0xD101_83FF, at: &c, into: &data) // +0x0c: sub  sp, sp, #0x60
        emit(0xA905_7BFD, at: &c, into: &data) // +0x10: stp  x29, x30, [sp, #0x50]
        emit(0x9101_43FD, at: &c, into: &data) // +0x14: add  x29, sp, #0x50
        emit(0xAA02_03F3, at: &c, into: &data) // +0x18: mov  x19, x2
        emit(0xAA01_03F4, at: &c, into: &data) // +0x1c: mov  x20, x1
        emit(0xAA00_03F5, at: &c, into: &data) // +0x20: mov  x21, x0
        precondition(c == blStrlenOffset)
        guard let blStrlen = ARM64.encodeDirectBranch(link: true, instructionOffset: c, target: strlenOffset) else {
            throw PatchfinderError.invalidFixture("bl strlen encode failed")
        }
        emit(blStrlen, at: &c, into: &data)    // +0x24: bl   strlen
        emit(0x8B00_02A8, at: &c, into: &data) // +0x28: add  x8, x21, x0
        emit(0x385F_F109, at: &c, into: &data) // +0x2c: ldurb w9, [x8, #-1]
        emit(0x7100_B93F, at: &c, into: &data) // +0x30: cmp  w9, #0x2e
        emit(0xD65F_0FFF, at: &c, into: &data) // +0x34: retab

        // strlen at strlenOffset (0x4300).
        c = strlenOffset
        emit(0xD503_237F, at: &c, into: &data) // pacibsp
        emit(0xD280_0000, at: &c, into: &data) // mov x0, #0
        emit(0xD65F_0FFF, at: &c, into: &data) // retab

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
        writeUInt32(0x19, at: offset, into: &data)
        writeUInt32(72, at: offset + 4, into: &data)
        let bytes = Array(name.utf8.prefix(16))
        for (i, b) in bytes.enumerated() {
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

    private func emit(_ word: UInt32, at cursor: inout UInt64, into data: inout Data) {
        writeUInt32(word, at: cursor, into: &data)
        cursor += 4
    }

    private func writeCString(_ string: String, at offset: UInt64, into data: inout Data) {
        let bytes = Array(string.utf8) + [0]
        for (i, b) in bytes.enumerated() {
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
