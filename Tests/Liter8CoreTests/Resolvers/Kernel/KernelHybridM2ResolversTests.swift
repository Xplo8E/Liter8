import XCTest
@testable import Liter8Core

final class KernelHybridM2ResolversTests: XCTestCase {
    // MARK: - KernelHybridSharedRegionResolver

    func testResolvesAndReResolvesSharedRegionIdempotentlyOnSyntheticKernel() throws {
        let builder = SyntheticM2Kernel()
        let image = try builder.buildImage()
        let resolver = KernelHybridSharedRegionResolver()

        let records = try resolver.resolve(in: image)
        XCTAssertEqual(records.map(\.id), [
            "kernel.hybrid-shared-region.create-size",
            "kernel.hybrid-shared-region.exception-bounds",
        ])
        XCTAssertEqual(Set(records.map(\.offset)).count, 2)

        let createRecord = records[0]
        XCTAssertEqual(createRecord.offset, builder.createSizeOffset)
        XCTAssertEqual(createRecord.originalBytes, littleEndian(0xB261_07F4)) // mov x20, #0x180000000
        XCTAssertEqual(createRecord.replacementBytes, littleEndian(0xD2C0_0054)) // movz x20, #2, lsl #32

        let excRecord = records[1]
        XCTAssertEqual(excRecord.offset, builder.excBoundsOffset)
        XCTAssertEqual(excRecord.originalBytes, littleEndian(0xB261_07EB)) // mov x11, #0x180000000
        XCTAssertEqual(excRecord.replacementBytes, littleEndian(0xD2C0_004B)) // movz x11, #2, lsl #32

        let applied = try GuardedPatchApplier.apply(records, to: image)
        XCTAssertEqual(applied.dispositions["kernel.hybrid-shared-region.create-size"], .applied)
        XCTAssertEqual(applied.dispositions["kernel.hybrid-shared-region.exception-bounds"], .applied)

        // SHARED_REGION_BASE_ARM64 right beside create-size must remain 0x180000000.
        let patchedImage = BinaryImage(data: applied.data)
        XCTAssertEqual(try patchedImage.readUInt32(at: builder.createBaseOffset), 0xB261_07F5)

        // Re-resolving and re-applying on already-patched image is idempotent.
        let reresolved = try resolver.resolve(in: patchedImage)
        XCTAssertEqual(reresolved, records)
        let reapplied = try GuardedPatchApplier.apply(reresolved, to: patchedImage)
        XCTAssertEqual(reapplied.data, applied.data)
        XCTAssertEqual(reapplied.dispositions["kernel.hybrid-shared-region.create-size"], .alreadyApplied)
        XCTAssertEqual(reapplied.dispositions["kernel.hybrid-shared-region.exception-bounds"], .alreadyApplied)
    }

    func testSharedRegionFailsClosedOnMissingOrAmbiguousAnchors() throws {
        let resolver = KernelHybridSharedRegionResolver()

        var missingLastID = SyntheticM2Kernel()
        missingLastID.includeLastIDString = false
        XCTAssertThrowsError(try resolver.resolve(in: try missingLastID.buildImage())) { error in
            guard case PatchfinderError.missingAnchor = error else {
                return XCTFail("expected missingAnchor, got \(error)")
            }
        }

        var missingLastIDXref = SyntheticM2Kernel()
        missingLastIDXref.emitLastIDReference = false
        XCTAssertThrowsError(try resolver.resolve(in: try missingLastIDXref.buildImage())) { error in
            guard case PatchfinderError.missingAnchor = error else {
                return XCTFail("expected missingAnchor, got \(error)")
            }
        }

        var duplicateLastID = SyntheticM2Kernel()
        duplicateLastID.duplicateLastIDString = true
        XCTAssertThrowsError(try resolver.resolve(in: try duplicateLastID.buildImage())) { error in
            guard case PatchfinderError.ambiguousAnchor = error else {
                return XCTFail("expected ambiguousAnchor, got \(error)")
            }
        }

        var missingSTPs = SyntheticM2Kernel()
        missingSTPs.includeSharedRegionSTPs = false
        XCTAssertThrowsError(try resolver.resolve(in: try missingSTPs.buildImage())) { error in
            guard case PatchfinderError.noCandidate = error else {
                return XCTFail("expected noCandidate, got \(error)")
            }
        }

        var duplicateCreateCandidate = SyntheticM2Kernel()
        duplicateCreateCandidate.duplicateCreateCandidate = true
        XCTAssertThrowsError(try resolver.resolve(in: try duplicateCreateCandidate.buildImage())) { error in
            guard case PatchfinderError.ambiguousCandidate = error else {
                return XCTFail("expected ambiguousCandidate, got \(error)")
            }
        }

        var missingExcAnchor = SyntheticM2Kernel()
        missingExcAnchor.includeExcString = false
        XCTAssertThrowsError(try resolver.resolve(in: try missingExcAnchor.buildImage())) { error in
            guard case PatchfinderError.missingAnchor = error else {
                return XCTFail("expected missingAnchor, got \(error)")
            }
        }

        var duplicateExcCandidate = SyntheticM2Kernel()
        duplicateExcCandidate.duplicateExcBoundsCandidate = true
        XCTAssertThrowsError(try resolver.resolve(in: try duplicateExcCandidate.buildImage())) { error in
            guard case PatchfinderError.ambiguousCandidate = error else {
                return XCTFail("expected ambiguousCandidate, got \(error)")
            }
        }
    }

    func testSharedRegionRejectsDamagedPreimageInApplier() throws {
        let builder = SyntheticM2Kernel()
        let image = try builder.buildImage()
        let records = try KernelHybridSharedRegionResolver().resolve(in: image)

        var corrupted = image.data
        let site = Int(builder.createSizeOffset)
        corrupted[site] ^= 0x01
        XCTAssertThrowsError(try GuardedPatchApplier.apply(records, to: BinaryImage(data: corrupted))) { error in
            guard case PatchfinderError.preimageMismatch(let id, _, _, _) = error else {
                return XCTFail("expected preimageMismatch, got \(error)")
            }
            XCTAssertEqual(id, "kernel.hybrid-shared-region.create-size")
        }
    }

    // MARK: - KernelHybridMachMsgResolver

    func testVerifiesMachMsg2SanitizerAndValidatorOnSyntheticKernel() throws {
        let builder = SyntheticM2Kernel()
        let image = try builder.buildImage()
        let records = try KernelHybridMachMsgResolver().resolve(in: image)
        XCTAssertEqual(records, [])
    }

    func testMachMsgFailsClosedWhenSanitizerMissingMalformedOrAmbiguous() throws {
        let resolver = KernelHybridMachMsgResolver()

        var missing = SyntheticM2Kernel()
        missing.includeMachMsg2 = false
        XCTAssertThrowsError(try resolver.resolve(in: try missing.buildImage())) { error in
            guard case PatchfinderError.missingAnchor = error else {
                return XCTFail("expected missingAnchor, got \(error)")
            }
        }

        var alteredMask = SyntheticM2Kernel()
        alteredMask.machMsgMaskUpperWord = 0xF2C0_07EA // 0x3f << 32 instead of 0x1f << 32
        XCTAssertThrowsError(try resolver.resolve(in: try alteredMask.buildImage())) { error in
            guard case PatchfinderError.missingAnchor = error else {
                return XCTFail("expected missingAnchor, got \(error)")
            }
        }

        var badValidator = SyntheticM2Kernel()
        badValidator.validMachMsgValidator = false
        XCTAssertThrowsError(try resolver.resolve(in: try badValidator.buildImage())) { error in
            guard case PatchfinderError.missingAnchor = error else {
                return XCTFail("expected missingAnchor, got \(error)")
            }
        }

        var ambiguous = SyntheticM2Kernel()
        ambiguous.duplicateMachMsg2 = true
        XCTAssertThrowsError(try resolver.resolve(in: try ambiguous.buildImage())) { error in
            guard case PatchfinderError.ambiguousAnchor = error else {
                return XCTFail("expected ambiguousAnchor, got \(error)")
            }
        }
    }

    func testBootHybridSEPResolverAndFixtureRegistryFailClosedOnMinimalBinary() throws {
        let image = try SyntheticM2Kernel().buildImage()
        XCTAssertThrowsError(try KernelBootHybridSEPResolver().resolve(in: image))

        // Both M2 resolver names are wired into FixtureManifest dispatch cleanly.
        let imageURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("liter8-m2-synthetic-\(UUID().uuidString).bin")
        try image.data.write(to: imageURL)
        defer { try? FileManager.default.removeItem(at: imageURL) }

        let digest = FixtureManifest.digest(of: image.data)
        let target = FixtureManifest.Target(device: "iPhone12,1", board: "d331", build: "22H390", component: "kernel")
        let sharedManifest = FixtureManifest(
            resolver: KernelHybridSharedRegionResolver.name,
            target: target,
            expectedSize: image.count,
            sha256: digest,
            expectedPatches: [
                .init(id: "kernel.hybrid-shared-region.create-size", offset: 0x4014, originalBytes: "f40761b2", replacementBytes: "5400c0d2"),
                .init(id: "kernel.hybrid-shared-region.exception-bounds", offset: 0x4224, originalBytes: "eb0761b2", replacementBytes: "4b00c0d2"),
            ],
            expectedOutputSHA256: nil
        )
        let sharedRecords = try sharedManifest.verify(binaryAt: imageURL)
        XCTAssertEqual(sharedRecords.count, 2)

        let machMsgManifest = FixtureManifest(
            resolver: KernelHybridMachMsgResolver.name,
            target: target,
            expectedSize: image.count,
            sha256: digest,
            expectedPatches: [],
            expectedOutputSHA256: digest
        )
        let machMsgRecords = try machMsgManifest.verify(binaryAt: imageURL)
        XCTAssertTrue(machMsgRecords.isEmpty)
    }

    // MARK: - Helpers

    private func littleEndian(_ word: UInt32) -> Data {
        var le = word.littleEndian
        return withUnsafeBytes(of: &le) { Data($0) }
    }
}

private struct SyntheticM2Kernel {
    var includeLastIDString = true
    var duplicateLastIDString = false
    var emitLastIDReference = true
    var includeSharedRegionSTPs = true
    var duplicateCreateCandidate = false
    var includeExcString = true
    var duplicateExcBoundsCandidate = false

    var includeMachMsg2 = true
    var duplicateMachMsg2 = false
    var validMachMsgValidator = true
    var machMsgMaskUpperWord: UInt32 = 0xF2C0_03EA // movk x10, #0x1f, lsl #32

    private(set) var createSizeOffset: UInt64 = 0
    private(set) var createBaseOffset: UInt64 = 0
    private(set) var excBoundsOffset: UInt64 = 0

    init() {
        // Precompute default offsets cleanly by initializing layout metrics in buildImage()
        // and exposing computed properties when callers need exact sites.
        createSizeOffset = 0x4014
        createBaseOffset = 0x4018
        excBoundsOffset = 0x4224
    }

    func buildImage() throws -> BinaryImage {
        var data = Data(count: 0xB000)

        let lastIDStringOffset: UInt64 = 0x8100
        let excStringOffset: UInt64 = 0x8200
        let dupLastIDOffset: UInt64 = 0x8300

        if includeLastIDString {
            writeCString("shared_region: vm_shared_region_lastid wrapped @%s:%d", at: lastIDStringOffset, into: &data)
        }
        if duplicateLastIDString {
            writeCString("shared_region: vm_shared_region_lastid wrapped @%s:%d", at: dupLastIDOffset, into: &data)
        }
        if includeExcString {
            writeCString("exc handler", at: excStringOffset, into: &data)
        }

        // Function 1: vm_shared_region_create at 0x4000..0x4100
        var c = UInt64(0x4000)
        emit(0xD503_237F, at: &c, into: &data) // pacibsp
        emit(0x5280_018C, at: &c, into: &data) // mov w12, #0xc (CPU_TYPE_ARM64 low)
        emit(0x72A0_200C, at: &c, into: &data) // movk w12, #0x100, lsl #16
        emit(0x6B0C_027F, at: &c, into: &data) // cmp w19, w12
        emit(0x5400_0081, at: &c, into: &data) // b.ne +0x10
        // c == 0x4014: SHARED_REGION_SIZE_ARM64 (x20)
        emit(0xB261_07F4, at: &c, into: &data) // mov x20, #0x180000000
        // c == 0x4018: SHARED_REGION_BASE_ARM64 (x21)
        emit(0xB261_07F5, at: &c, into: &data) // mov x21, #0x180000000
        if duplicateCreateCandidate {
            emit(0x1400_0008, at: &c, into: &data) // b +0x20 -> common_init
            emit(0x6B0C_027F, at: &c, into: &data)
            emit(0x5400_0081, at: &c, into: &data)
            emit(0xB261_07F4, at: &c, into: &data)
            emit(0xB261_07F5, at: &c, into: &data)
            emit(0x1400_0003, at: &c, into: &data)
            emit(0xD420_0020, at: &c, into: &data) // brk #1
            emit(0xD420_0020, at: &c, into: &data) // brk #1
        } else {
            emit(0x1400_0002, at: &c, into: &data) // b +8 -> common_init (at c + 4)
            emit(0xD420_0020, at: &c, into: &data) // brk #1
        }
        // common_init:
        emit(0xAA14_03E2, at: &c, into: &data) // mov x2, x20 (vm_map_create_options max)
        if includeSharedRegionSTPs {
            // stp x21, x20, [x22, #0x38] & [x22, #0x48]
            emit(0xA903_D2D5, at: &c, into: &data)
            emit(0xA904_D2D5, at: &c, into: &data)
        } else {
            emit(0xD503_201F, at: &c, into: &data)
            emit(0xD503_201F, at: &c, into: &data)
        }
        if emitLastIDReference {
            // Regression guard: real 22H390 re-materializes CPU_TYPE_ARM64 into a scratch
            // register (w10 at 0xf97748) later in vm_shared_region_create; it must not shadow w22.
            emit(0x5280_018A, at: &c, into: &data) // mov w10, #0xc
            emit(0x72A0_200A, at: &c, into: &data) // movk w10, #0x100, lsl #16
            guard let adrp = ARM64.encodeADRP(register: 0, instructionOffset: c, target: lastIDStringOffset),
                  let add = ARM64.encodeAddImmediate(destination: 0, source: 0, immediate: UInt32(lastIDStringOffset & 0xFFF)) else {
                throw PatchfinderError.invalidPatch(id: "synthetic", reason: "failed ADRP/ADD encode")
            }
            emit(adrp, at: &c, into: &data)
            emit(add, at: &c, into: &data)
        }
        emit(0xD65F_0FFF, at: &c, into: &data) // retab

        // Function 2: caller referencing "exc handler" at 0x4180 -> bl 0x4200
        var caller = UInt64(0x4180)
        emit(0xD503_237F, at: &caller, into: &data)
        guard let excAdrp = ARM64.encodeADRP(register: 1, instructionOffset: caller, target: excStringOffset),
              let excAdd = ARM64.encodeAddImmediate(destination: 1, source: 1, immediate: UInt32(excStringOffset & 0xFFF)) else {
            throw PatchfinderError.invalidPatch(id: "synthetic", reason: "failed exc ADRP/ADD encode")
        }
        emit(excAdrp, at: &caller, into: &data)
        emit(excAdd, at: &caller, into: &data)
        emit(0x5280_0022, at: &caller, into: &data) // mov w2, #1
        let excHelperOffset: UInt64 = 0x4200
        guard let blHelper = ARM64.encodeDirectBranch(link: true, instructionOffset: caller, target: excHelperOffset) else {
            throw PatchfinderError.invalidPatch(id: "synthetic", reason: "failed exc BL encode")
        }
        emit(blHelper, at: &caller, into: &data)
        emit(0xD65F_0FFF, at: &caller, into: &data)

        // Function 3: exc handler helper at 0x4200
        var h = excHelperOffset
        emit(0xD503_237F, at: &h, into: &data) // pacibsp
        emit(0xD503_201F, at: &h, into: &data) // nop
        emit(0xD503_201F, at: &h, into: &data) // nop
        emit(0xD503_201F, at: &h, into: &data) // nop
        emit(0xD503_201F, at: &h, into: &data) // nop
        // 0x4214: TBI strip + subtract base + cmp 0x180000000:
        emit(0x9240_DD4A, at: &h, into: &data) // and x10, x10, #0xffffffffffffff
        emit(0xB25F_7BEB, at: &h, into: &data) // mov x11, #-0x200000000
        emit(0xF2B0_000B, at: &h, into: &data) // movk x11, #0x8000, lsl #16
        emit(0x8B0B_014A, at: &h, into: &data) // add x10, x10, x11
        // 0x4224:
        emit(0xB261_07EB, at: &h, into: &data) // mov x11, #0x180000000
        emit(0xEB0B_015F, at: &h, into: &data) // cmp x10, x11
        emit(0x5400_0088, at: &h, into: &data) // b.hi +0x10
        emit(0xF940_12AA, at: &h, into: &data) // ldr x10, [x21, #0x20]
        emit(0xB276_014A, at: &h, into: &data) // orr x10, x10, #0x400
        if duplicateExcBoundsCandidate {
            emit(0x9240_DD4A, at: &h, into: &data)
            emit(0xB25F_7BEB, at: &h, into: &data)
            emit(0xF2B0_000B, at: &h, into: &data)
            emit(0x8B0B_014A, at: &h, into: &data)
            emit(0xB261_07EB, at: &h, into: &data)
            emit(0xEB0B_015F, at: &h, into: &data)
            emit(0x5400_0088, at: &h, into: &data)
            emit(0xF940_12AA, at: &h, into: &data)
            emit(0xB276_014A, at: &h, into: &data)
        }
        emit(0xD65F_0FFF, at: &h, into: &data) // retab

        // Function 4 & 5: mach_msg2_trap sanitizer + validator
        if includeMachMsg2 {
            let validatorOffset: UInt64 = 0x4500
            try emitMachMsg2Site(at: 0x4380, validatorOffset: validatorOffset, into: &data)
            if duplicateMachMsg2 {
                try emitMachMsg2Site(at: 0x4420, validatorOffset: validatorOffset, into: &data)
            }
            var v = validatorOffset
            emit(0xB241_07E9, at: &v, into: &data) // mov x9, #0x8000000000000001
            emit(0xEA20_013F, at: &v, into: &data) // bics xzr, x9, x0
            emit(0x5400_0101, at: &v, into: &data) // b.ne +0x20
            emit(0xD2C0_01A9, at: &v, into: &data) // mov x9, #0xd00000000
            emit(0xD2C0_002A, at: &v, into: &data) // mov x10, #0x100000000
            emit(0xD2C0_02C9, at: &v, into: &data) // mov x9, #0x1600000000
            if validMachMsgValidator {
                emit(0x0E20_5800, at: &v, into: &data) // cnt.8b v0, v0
                emit(0x2E30_3800, at: &v, into: &data) // uaddlv.8b h0, v0
            } else {
                emit(0xD503_201F, at: &v, into: &data)
                emit(0xD503_201F, at: &v, into: &data)
            }
            emit(0x5280_0260, at: &v, into: &data) // mov w0, #0x13
            emit(0x72A2_0000, at: &v, into: &data) // movk w0, #0x1000, lsl #16
            emit(0xD65F_03C0, at: &v, into: &data) // ret
        }

        writeMachOHeader(into: &data)
        return BinaryImage(data: data)
    }

    private func emitMachMsg2Site(
        at start: UInt64,
        validatorOffset: UInt64,
        into data: inout Data
    ) throws {
        var m = start
        emit(0xD503_237F, at: &m, into: &data) // pacibsp
        emit(0xD29B_77EA, at: &m, into: &data) // mov x10, #0xdbbf
        emit(0xF2A1_F6CA, at: &m, into: &data) // movk x10, #0xfb6, lsl #16
        emit(machMsgMaskUpperWord, at: &m, into: &data) // movk x10, #0x1f, lsl #32
        emit(0xB270_014B, at: &m, into: &data) // orr x11, x10, #0x10000
        emit(0x8A0B_028B, at: &m, into: &data) // and x11, x20, x11
        emit(0x8A0A_028A, at: &m, into: &data) // and x10, x20, x10
        emit(0xB24E_014A, at: &m, into: &data) // orr x10, x10, #0x4000000000000
        emit(0xF270_029F, at: &m, into: &data) // tst x20, #0x10000
        emit(0x9A8A_0176, at: &m, into: &data) // csel x22, x11, x10, eq
        emit(0xB241_02D5, at: &m, into: &data) // orr x21, x22, #0x8000000000000000
        emit(0xAA15_03E0, at: &m, into: &data) // mov x0, x21
        guard let blValidator = ARM64.encodeDirectBranch(link: true, instructionOffset: m, target: validatorOffset) else {
            throw PatchfinderError.invalidPatch(id: "synthetic", reason: "failed validator BL encode")
        }
        emit(blValidator, at: &m, into: &data)
        emit(0xD65F_0FFF, at: &m, into: &data) // retab
    }

    private func emit(_ word: UInt32, at offset: inout UInt64, into data: inout Data) {
        var le = word.littleEndian
        let bytes = withUnsafeBytes(of: &le) { Data($0) }
        data.replaceSubrange(Int(offset)..<(Int(offset) + 4), with: bytes)
        offset += 4
    }

    private func writeCString(_ value: String, at offset: UInt64, into data: inout Data) {
        var bytes = Data(value.utf8)
        bytes.append(0)
        data.replaceSubrange(Int(offset)..<(Int(offset) + bytes.count), with: bytes)
    }

    private func writeMachOHeader(into data: inout Data) {
        var cmd = Data()
        // LC_SEGMENT_64 __TEXT + __text section (0x4000..0x8000)
        appendUInt32(0x19, to: &cmd)
        appendUInt32(72 + 80, to: &cmd)
        appendFixedString("__TEXT", count: 16, to: &cmd)
        appendUInt64(0xFFFF_FFF0_0700_4000, to: &cmd)
        appendUInt64(0x8000, to: &cmd)
        appendUInt64(0, to: &cmd)
        appendUInt64(0x8000, to: &cmd)
        appendUInt32(5, to: &cmd)
        appendUInt32(5, to: &cmd)
        appendUInt32(1, to: &cmd)
        appendUInt32(0, to: &cmd)

        appendFixedString("__text", count: 16, to: &cmd)
        appendFixedString("__TEXT", count: 16, to: &cmd)
        appendUInt64(0xFFFF_FFF0_0700_8000, to: &cmd)
        appendUInt64(0x4000, to: &cmd)
        appendUInt32(0x4000, to: &cmd)
        appendUInt32(2, to: &cmd)
        appendUInt32(0, to: &cmd)
        appendUInt32(0, to: &cmd)
        appendUInt32(0x8000_0400, to: &cmd)
        appendUInt32(0, to: &cmd)
        appendUInt32(0, to: &cmd)
        appendUInt32(0, to: &cmd)

        // LC_SEGMENT_64 __DATA_CONST + __cstring (0x8000..0xB000)
        appendUInt32(0x19, to: &cmd)
        appendUInt32(72 + 80, to: &cmd)
        appendFixedString("__DATA_CONST", count: 16, to: &cmd)
        appendUInt64(0xFFFF_FFF0_0700_C000, to: &cmd)
        appendUInt64(0x3000, to: &cmd)
        appendUInt64(0x8000, to: &cmd)
        appendUInt64(0x3000, to: &cmd)
        appendUInt32(1, to: &cmd)
        appendUInt32(1, to: &cmd)
        appendUInt32(1, to: &cmd)
        appendUInt32(0, to: &cmd)

        appendFixedString("__cstring", count: 16, to: &cmd)
        appendFixedString("__DATA_CONST", count: 16, to: &cmd)
        appendUInt64(0xFFFF_FFF0_0700_C000, to: &cmd)
        appendUInt64(0x3000, to: &cmd)
        appendUInt32(0x8000, to: &cmd)
        appendUInt32(0, to: &cmd)
        appendUInt32(0, to: &cmd)
        appendUInt32(0, to: &cmd)
        appendUInt32(2, to: &cmd)
        appendUInt32(0, to: &cmd)
        appendUInt32(0, to: &cmd)
        appendUInt32(0, to: &cmd)

        var header = Data()
        appendUInt32(0xFEED_FACF, to: &header)
        appendUInt32(0x0100_000C, to: &header)
        appendUInt32(0, to: &header)
        appendUInt32(2, to: &header) // MH_EXECUTE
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
