import Foundation
import XCTest
@testable import Liter8Core

final class IBSSValidateResolverTests: XCTestCase {
    private var packageRoot: URL {
        liter8PackageRoot(from: #filePath)
    }

    private var beta4IBSS: URL {
        liter8PrivateFixtureRoot(from: #filePath)
            .appendingPathComponent("offsets/ibss/iBSS.raw")
    }

    func testBeta4ResolverMatchesKnownOracle() throws {
        guard FileManager.default.fileExists(atPath: beta4IBSS.path) else {
            throw XCTSkip("local beta-4 iBSS fixture is absent")
        }
        let image = try BinaryImage(contentsOf: beta4IBSS)
        let records = try IBSSValidateResolver().resolve(in: image)

        XCTAssertEqual(records.map(\.offset), [0x23728, 0x2372C])
        XCTAssertEqual(records.compactMap(\.originalWord), [0x54000701, 0xAA1403E0])
        XCTAssertEqual(records.compactMap(\.replacementWord), [0xD503201F, 0xD2800000])
    }

    func testMissingAnchorDoesNotFallBackToKnownOffset() throws {
        // Keep the buffer large enough to contain the known beta-4 offset. A
        // pass here therefore proves there is no hidden fixed-offset fallback.
        let fixture = Data(repeating: 0, count: 0x24000)
        XCTAssertThrowsError(try IBSSValidateResolver().resolve(in: BinaryImage(data: fixture))) { error in
            XCTAssertEqual(error as? PatchfinderError, .missingAnchor(IBSSValidateResolver.anchor))
        }
    }

    func testADRPAddResolvesBeta4AnchorReference() throws {
        guard FileManager.default.fileExists(atPath: beta4IBSS.path) else {
            throw XCTSkip("local beta-4 iBSS fixture is absent")
        }
        let image = try BinaryImage(contentsOf: beta4IBSS)
        let anchor = try XCTUnwrap(image.findAll(utf8: IBSSValidateResolver.anchor, nulTerminated: true).first)
        let references = try ARM64.adrpAddReferences(in: image, to: anchor)
        XCTAssertTrue(references.contains { $0.adrpOffset == 0x23810 })
    }

    func testManifestVerifiesExactBeta4Fixture() throws {
        guard FileManager.default.fileExists(atPath: beta4IBSS.path) else {
            throw XCTSkip("local beta-4 iBSS fixture is absent")
        }
        let manifestURL = packageRoot.appendingPathComponent(
            "fixtures/24A5390f/n104ap/ibss-n104-24A5390f.json"
        )
        let manifest = try FixtureManifest.load(from: manifestURL)
        XCTAssertEqual(try manifest.verify(binaryAt: beta4IBSS).count, 2)
    }

    func testGuardedApplierProducesExpectedWords() throws {
        guard FileManager.default.fileExists(atPath: beta4IBSS.path) else {
            throw XCTSkip("local beta-4 iBSS fixture is absent")
        }
        let image = try BinaryImage(contentsOf: beta4IBSS)
        let records = try IBSSValidateResolver().resolve(in: image)
        let result = try GuardedPatchApplier.apply(records, to: image)
        let patched = BinaryImage(data: result.data)

        XCTAssertEqual(try patched.readUInt32(at: 0x23728), 0xD503201F)
        XCTAssertEqual(try patched.readUInt32(at: 0x2372C), 0xD2800000)
        XCTAssertEqual(result.dispositions["ibss.validate-asn1.branch"], .applied)
    }

    func testGuardedApplierRejectsWrongPreimageWithoutOutput() throws {
        let record = PatchRecord(
            id: "test",
            component: "fixture",
            offset: 4,
            original: 0x11111111,
            replacement: 0x22222222,
            summary: "test",
            evidence: []
        )
        let image = BinaryImage(data: Data(repeating: 0xAA, count: 16))

        XCTAssertThrowsError(try GuardedPatchApplier.apply([record], to: image)) { error in
            XCTAssertEqual(
                error as? PatchfinderError,
                .preimageMismatch(
                    id: "test",
                    offset: 4,
                    expected: Data([0x11, 0x11, 0x11, 0x11]),
                    found: Data([0xAA, 0xAA, 0xAA, 0xAA])
                )
            )
        }
    }

    func testBeta4BootArgsResolverMatchesKnownOracle() throws {
        guard FileManager.default.fileExists(atPath: beta4IBSS.path) else {
            throw XCTSkip("local beta-4 iBSS fixture is absent")
        }
        let image = try BinaryImage(contentsOf: beta4IBSS)
        let records = try IBSSBootArgsResolver().resolve(in: image)
        let byID = Dictionary(uniqueKeysWithValues: records.map { ($0.id, $0) })

        XCTAssertEqual(byID["ibss.boot-args.adrp"]?.offset, 0x2AA28)
        XCTAssertEqual(byID["ibss.boot-args.adrp"]?.originalWord, 0xF0000862)
        XCTAssertEqual(byID["ibss.boot-args.adrp"]?.replacementWord, 0xD0000522)
        XCTAssertEqual(byID["ibss.boot-args.add"]?.offset, 0x2AA2C)
        XCTAssertEqual(byID["ibss.boot-args.add"]?.originalWord, 0x91073C42)
        XCTAssertEqual(byID["ibss.boot-args.add"]?.replacementWord, 0x9138C042)
        XCTAssertEqual(byID["ibss.boot-args.string"]?.offset, 0xD0E30)

        var expectedString = Data(IBSSBootArgsResolver.normalBootArguments.utf8)
        expectedString.append(0)
        XCTAssertEqual(byID["ibss.boot-args.string"]?.replacementBytes, expectedString)
    }

    func testBootArgsResolverRejectsFormatConversions() throws {
        let image = BinaryImage(data: Data(repeating: 0, count: 0x1000))
        XCTAssertThrowsError(
            try IBSSBootArgsResolver(bootArguments: "-v %s").resolve(in: image)
        ) { error in
            XCTAssertEqual(
                error as? PatchfinderError,
                .invalidPatch(
                    id: IBSSBootArgsResolver.name,
                    reason: "boot arguments contain a printf conversion"
                )
            )
        }
    }

    func testCombinedBeta4IBSSPlanAppliesAllFiveRanges() throws {
        guard FileManager.default.fileExists(atPath: beta4IBSS.path) else {
            throw XCTSkip("local beta-4 iBSS fixture is absent")
        }
        let image = try BinaryImage(contentsOf: beta4IBSS)
        let records = try IBSSNormalResolver().resolve(in: image)
        let result = try GuardedPatchApplier.apply(records, to: image)
        let patched = BinaryImage(data: result.data)

        XCTAssertEqual(records.count, 5)
        XCTAssertEqual(try patched.readUInt32(at: 0x23728), 0xD503201F)
        XCTAssertEqual(try patched.readUInt32(at: 0x2372C), 0xD2800000)
        XCTAssertEqual(try patched.readUInt32(at: 0x2AA28), 0xD0000522)
        XCTAssertEqual(try patched.readUInt32(at: 0x2AA2C), 0x9138C042)
        XCTAssertEqual(result.dispositions.values.filter { $0 == .applied }.count, 5)
    }

    func testNormalManifestVerifiesSitesAndCompleteOutput() throws {
        guard FileManager.default.fileExists(atPath: beta4IBSS.path) else {
            throw XCTSkip("local beta-4 iBSS fixture is absent")
        }
        let manifestURL = packageRoot
            .appendingPathComponent("fixtures/24A5390f/n104ap/ibss-normal-n104-24A5390f.json")
        let manifest = try FixtureManifest.load(from: manifestURL)

        // The manifest checks the pristine input identity, all five records and
        // the SHA-256 of the fully patched result.
        XCTAssertEqual(try manifest.verify(binaryAt: beta4IBSS).count, 5)
    }

    func testRestoreAndRamdiskPlansMatchReviewedOutputs() throws {
        guard FileManager.default.fileExists(atPath: beta4IBSS.path) else {
            throw XCTSkip("local beta-4 iBSS fixture is absent")
        }

        // Each manifest binds the resolver to the pristine payload, checks all
        // five selected ranges, then hashes the entire result. The output hashes
        // come from the reviewed mode-specific manifests. The restore oracle
        // retains Python parity; the SSHRD oracle additionally records the
        // n104 backlight handoff that still needs visual device confirmation.
        for fixture in [
            "ibss-restore-n104-24A5390f.json",
            "ibss-ramdisk-n104-24A5390f.json",
        ] {
            let manifest = try FixtureManifest.load(
                from: packageRoot.appendingPathComponent("fixtures/24A5390f/n104ap/\(fixture)")
            )
            XCTAssertEqual(try manifest.verify(binaryAt: beta4IBSS).count, 5)
        }
    }
}

// MARK: - A12 fall-through variant (iOS 18 / iBoot 11881.140.96)

extension IBSSValidateResolverTests {
    /// Synthetic image reproducing the A12 callback layout measured on the
    /// 22H390 d331/d331p iBSS: the unknown-type arm has no conditional branch.
    /// It is   BL validator; BL log; STR X8,[SP]; ADRP X1,"Unknown ASN1..";
    ///         ADD X1,X1,#imm; B fail   with  fail: MOV W0,#0; BL print;
    ///         ADD W0,W19,#7; MOV W20,#-1; B log2   with log2: BL; B exit
    /// and   exit: LDUR X8,[X29,#-0x58]; ADRP X9; ADD X9; LDR X9,[X9];
    ///        CMP X9,X8; B.NE chk_fail; MOV X0,X20; ...
    private func a12SyntheticImage(anchorDuplicate: Bool = false) throws -> (BinaryImage, UInt64) {
        var data = Data(repeating: 0, count: 0x4000)
        func put(_ word: UInt32, at offset: Int) {
            var le = word.littleEndian
            data.replaceSubrange(offset..<offset + 4, with: Data(bytes: &le, count: 4))
        }
        func b(from: Int, to: Int) -> UInt32 {
            0x1400_0000 | UInt32(bitPattern: Int32((to - from) / 4)) & 0x03FF_FFFF
        }
        let anchor = "Unknown ASN1 type %llu\n"
        let anchorData = Array(anchor.utf8) + [0]
        let anchorOffset = 0x2000 + (anchorDuplicate ? 0x80 : 0)
        data.replaceSubrange(anchorOffset..<anchorOffset + anchorData.count, with: Data(anchorData))
        if anchorDuplicate {
            data.replaceSubrange(0x2000..<0x2000 + anchorData.count, with: Data(anchorData))
        }

        let call = 0x1000
        put(0x9400_0010, at: call)          // BL validator
        put(0x9400_0011, at: call + 4)      // BL log
        put(0xF900_03E8, at: call + 8)      // STR X8,[SP]
        // ADRP X1, page(anchor) at call+12
        let adrp = ARM64.encodeADRP(register: 1, instructionOffset: UInt64(call + 12), target: UInt64(anchorOffset))!
        put(adrp, at: call + 12)
        put(ARM64.encodeAddImmediate(destination: 1, source: 1, immediate: UInt32(anchorOffset & 0xFFF))!, at: call + 16)
        let fail = 0x1100
        put(b(from: call + 20, to: fail), at: call + 20)

        put(0xD280_0000, at: fail)          // MOV W0,#0
        put(0x9400_0012, at: fail + 4)      // BL print
        put(0x1100_0260, at: fail + 8)      // ADD W0,W19,#7
        put(0x1280_0014, at: fail + 12)     // MOV W20,#-1
        let log2 = 0x1200
        put(b(from: fail + 16, to: log2), at: fail + 16)
        put(0x9400_0013, at: log2)          // BL
        let exit = 0x1300
        put(b(from: log2 + 4, to: exit), at: log2 + 4)

        put(0xF85A_83A8, at: exit)          // LDUR X8,[X29,#-0x58]
        put(0x9000_0009, at: exit + 4)      // ADRP X9
        put(0x9100_0129, at: exit + 8)      // ADD X9,X9,#4
        put(0xF940_0129, at: exit + 12)     // LDR X9,[X9]
        put(0xEB08_013F, at: exit + 16)     // CMP X9,X8
        put(0x5400_0021, at: exit + 20)     // B.NE
        put(0xAA14_03E0, at: exit + 24)     // MOV X0,X20
        return (try BinaryImage(data: data), UInt64(call))
    }

    func testA12FallthroughVariantResolvesFromControlFlow() throws {
        let (image, call) = try a12SyntheticImage()
        let records = try IBSSValidateResolver().resolve(in: image)

        XCTAssertEqual(records.map(\.id), ["ibss.validate-asn1.status", "ibss.validate-asn1.branch"])
        XCTAssertEqual(records.map(\.offset), [call, call + 4])
        XCTAssertEqual(records.compactMap(\.originalWord), [0x9400_0010, 0x9400_0011])
        XCTAssertEqual(records[0].replacementWord, 0x5280_0014) // MOV W20,#0
        // The replacement branch must land exactly on the canary load.
        let branchWord = try XCTUnwrap(records[1].replacementWord)
        XCTAssertEqual(ARM64.directBranchTarget(instruction: branchWord, at: call + 4), 0x1300)
    }

    func testA12VariantRejectsMissingFailTail() throws {
        // Remove the forced `MOV W20,#-1`: the site is then an unrelated
        // print, not the unknown-type failure arm, and must not resolve.
        let (image, _) = try a12SyntheticImage()
        var data = try image.bytes(at: 0, count: image.count)
        var nop = ARM64.nop.littleEndian
        data.replaceSubrange(0x1100 + 12..<0x1100 + 16, with: Data(bytes: &nop, count: 4))
        XCTAssertThrowsError(try IBSSValidateResolver().resolve(in: BinaryImage(data: data)))
    }

    func testA12VariantRejectsDuplicatedAnchor() throws {
        let (image, _) = try a12SyntheticImage(anchorDuplicate: true)
        XCTAssertThrowsError(try IBSSValidateResolver().resolve(in: image)) { error in
            XCTAssertEqual(error as? PatchfinderError, .ambiguousAnchor(IBSSValidateResolver.anchor, count: 2))
        }
    }

    /// The variant applies through the guarded applier with an exact
    /// pre-image and is idempotent (already-applied bytes are accepted).
    func testA12VariantGuardedApplyIsIdempotent() throws {
        let (image, _) = try a12SyntheticImage()
        let records = try IBSSValidateResolver().resolve(in: image)
        let first = try GuardedPatchApplier.apply(records, to: image)
        let patched = BinaryImage(data: first.data)
        // Already-applied bytes are accepted and nothing changes again.
        let second = try GuardedPatchApplier.apply(records, to: patched)
        XCTAssertEqual(second.data, first.data)
        // Wrong pre-image (neither original nor replacement) must fail closed.
        var corrupt = try image.bytes(at: 0, count: image.count)
        corrupt[0x1000] = 0xFF
        XCTAssertThrowsError(try GuardedPatchApplier.apply(records, to: BinaryImage(data: corrupt)))
    }
}
