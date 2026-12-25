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

// MARK: - Inline stack-canary epilogue (iOS 18 / iBoot 11881.140.96)

extension IBSSValidateResolverTests {
    /// Synthetic image reproducing the callback epilogue measured on the 22H390
    /// d331/d331p iBSS: the `b.ne` leaves an inline stack-canary compare, and its
    /// target is the `__stack_chk_fail` call that then falls through to the
    /// "Unknown ASN1 type" print (which is why the string xref alone misleads).
    ///
    ///   0x0F00 PACIBSP                          ; frame prologue
    ///   0x0F04 SUB  SP,SP,#0xE0
    ///   0x0F08 STP  X29,X30,[SP,#0xD0]          ; pairs with the epilogue LDP
    ///   0x1068 MOVN W20,#-1                     ; default-error status `x20`
    ///   0x106C LDUR X8,[X29,#-0x58]
    ///   0x1070 ADRP X9, page
    ///   0x1074 ADD  X9,X9,#imm
    ///   0x1078 LDR  X9,[X9]
    ///   0x107C CMP  X9,X8
    ///   0x1080 B.NE 0x1100          <- record 1 -> NOP
    ///   0x1084 MOV  X0,X20          <- record 2 -> MOV X0,#0
    ///   0x1088 LDP  X29,X30,[SP,#0xD0]
    ///   0x1100 BL   __stack_chk_fail ; only direct brancher: the B.NE at 0x1080
    ///   0x1104 NOP
    ///   0x1108 ADRP X1, page(anchor) ; the unique anchor xref
    ///   0x110C ADD  X1,X1,#imm
    ///   0x2000 "Unknown ASN1 type %llu\n\0" (again at 0x2800 when duplicated)
    private func canaryEpilogueBytes(anchorDuplicate: Bool = false) throws -> (Data, UInt64) {
        let site = 0x1080
        var data = Data(repeating: 0, count: 0x4000)
        let anchor = Array(IBSSValidateResolver.anchor.utf8) + [0]
        data.replaceSubrange(0x2000..<0x2000 + anchor.count, with: Data(anchor))
        if anchorDuplicate {
            data.replaceSubrange(0x2800..<0x2800 + anchor.count, with: Data(anchor))
        }

        // Function prologue the epilogue's frame reload pairs with.
        writeWord(0xD503_237F, 0x0F00, into: &data) // PACIBSP
        writeWord(0xD103_83FF, 0x0F04, into: &data) // SUB SP,SP,#0xE0
        writeWord(0xA90D_7BFD, 0x0F08, into: &data) // STP X29,X30,[SP,#0xD0]
        // The default-error status `x20` that flows out through MOV X0,X20.
        writeWord(0x1280_0014, 0x1068, into: &data) // MOVN W20,#-1

        // The canary block feeding the compare.
        writeWord(0xF85A_83A8, 0x106C, into: &data) // LDUR X8,[X29,#-0x58]
        writeWord(try XCTUnwrap(ARM64.encodeADRP(register: 9, instructionOffset: 0x1070, target: 0x1000)), 0x1070, into: &data)
        writeWord(try XCTUnwrap(ARM64.encodeAddImmediate(destination: 9, source: 9, immediate: 0x18)), 0x1074, into: &data)
        writeWord(0xF940_0129, 0x1078, into: &data) // LDR X9,[X9]
        writeWord(0xEB08_013F, 0x107C, into: &data) // CMP X9,X8

        // Exit branch, forced result and frame reload.
        writeWord(branchIfNotEqual(from: site, to: 0x1100), site, into: &data)
        writeWord(0xAA14_03E0, site + 4, into: &data)   // MOV X0,X20
        writeWord(0xA94D_7BFD, site + 8, into: &data)   // LDP X29,X30,[SP,#0xD0]

        // Stack-check failure block, entered only from the patched branch.
        writeWord(0x9400_0008, 0x1100, into: &data)     // BL __stack_chk_fail
        writeWord(ARM64.nop, 0x1104, into: &data)
        writeWord(try XCTUnwrap(ARM64.encodeADRP(register: 1, instructionOffset: 0x1108, target: 0x2000)), 0x1108, into: &data)
        writeWord(try XCTUnwrap(ARM64.encodeAddImmediate(destination: 1, source: 1, immediate: 0x2000 & 0xFFF)), 0x110C, into: &data)
        return (data, UInt64(site))
    }

    func testStackCanaryEpilogueResolvesBothRecords() throws {
        let (data, site) = try canaryEpilogueBytes()
        let records = try IBSSValidateResolver().resolve(in: BinaryImage(data: data))

        // The wrong A12 sites emitted `ibss.validate-asn1.status`; this shape
        // must emit exactly the n104 pair, on the epilogue branch and result.
        XCTAssertEqual(records.map(\.id), ["ibss.validate-asn1.branch", "ibss.validate-asn1.result"])
        XCTAssertEqual(records.map(\.offset), [site, site + 4])
        XCTAssertEqual(records.compactMap(\.originalWord), [0x5400_0401, 0xAA14_03E0])
        XCTAssertEqual(records.compactMap(\.replacementWord), [ARM64.nop, ARM64.movX0Zero])
    }

    /// Without the canary load the predecessor is a bare `cmp`, which only
    /// matches the 553 unrelated canary compares in a real image.
    func testStackCanaryEpilogueRejectsMissingCanaryLoad() throws {
        var (data, _) = try canaryEpilogueBytes()
        writeWord(ARM64.nop, 0x106C, into: &data)
        let image = BinaryImage(data: data)
        XCTAssertThrowsError(try IBSSValidateResolver().resolve(in: image)) { error in
            XCTAssertEqual(error as? PatchfinderError, .noCandidate(IBSSValidateResolver.name))
        }
    }

    /// The branch must reach the `__stack_chk_fail` call, not an arbitrary
    /// block that happens to be followed by the anchor print.
    func testStackCanaryEpilogueRejectsNonCallBranchTarget() throws {
        var (data, _) = try canaryEpilogueBytes()
        writeWord(ARM64.nop, 0x1100, into: &data)
        let image = BinaryImage(data: data)
        XCTAssertThrowsError(try IBSSValidateResolver().resolve(in: image)) { error in
            XCTAssertEqual(error as? PatchfinderError, .noCandidate(IBSSValidateResolver.name))
        }
    }

    /// A second direct branch into the fail call breaks the "no other direct
    /// branch targets it" proof, even with the canary block intact and the
    /// default-error status present.
    func testStackCanaryEpilogueRejectsSecondBrancherToFailCall() throws {
        var (data, _) = try canaryEpilogueBytes()
        writeWord(branch(from: 0x1000, to: 0x1100), 0x1000, into: &data) // B 0x1100
        let image = BinaryImage(data: data)
        XCTAssertThrowsError(try IBSSValidateResolver().resolve(in: image)) { error in
            XCTAssertEqual(error as? PatchfinderError, .noCandidate(IBSSValidateResolver.name))
        }
    }

    /// The corroborator is load-bearing: without the `movn w20,#-1` the pair
    /// could be an unrelated canary check whose fail block precedes the print.
    func testStackCanaryEpilogueRejectsMissingDefaultErrorStatus() throws {
        var (data, _) = try canaryEpilogueBytes()
        writeWord(ARM64.nop, 0x1068, into: &data)
        let image = BinaryImage(data: data)
        XCTAssertThrowsError(try IBSSValidateResolver().resolve(in: image)) { error in
            XCTAssertEqual(error as? PatchfinderError, .noCandidate(IBSSValidateResolver.name))
        }
    }

    /// No frame prologue in reach: the body cannot be delimited, so the site
    /// must fail closed instead of trusting a nearby `movn w20,#-1`.
    func testStackCanaryEpilogueRejectsMissingFramePrologue() throws {
        var (data, _) = try canaryEpilogueBytes()
        writeWord(ARM64.nop, 0x0F00, into: &data)
        let image = BinaryImage(data: data)
        XCTAssertThrowsError(try IBSSValidateResolver().resolve(in: image)) { error in
            XCTAssertEqual(error as? PatchfinderError, .noCandidate(IBSSValidateResolver.name))
        }
    }

    /// The prologue walk is nearest-match, so a decoy `pacibsp; sub sp,sp,#0xe0`
    /// earlier in the buffer could donate a body to a site whose real frame uses
    /// another size. The decoy's body then contains the site's real prologue, so
    /// it is not one uninterrupted function and must be rejected.
    func testStackCanaryEpilogueRejectsDecoyPrologue() throws {
        var (data, _) = try canaryEpilogueBytes()
        writeWord(0xD103_03FF, 0x0F04, into: &data) // SUB SP,SP,#0xC0: not the canary form's frame
        writeWord(0xD503_237F, 0x0E00, into: &data) // decoy PACIBSP
        writeWord(0xD103_83FF, 0x0E04, into: &data) // decoy SUB SP,SP,#0xE0
        writeWord(0xA90D_7BFD, 0x0E08, into: &data) // decoy STP X29,X30,[SP,#0xD0]
        writeWord(0x1280_0014, 0x0E0C, into: &data) // decoy MOVN W20,#-1
        XCTAssertThrowsError(try IBSSValidateResolver().resolve(in: BinaryImage(data: data))) { error in
            XCTAssertEqual(error as? PatchfinderError, .noCandidate(IBSSValidateResolver.name))
        }
    }

    func testStackCanaryEpilogueRejectsDuplicatedAnchor() throws {
        let (data, _) = try canaryEpilogueBytes(anchorDuplicate: true)
        XCTAssertThrowsError(try IBSSValidateResolver().resolve(in: BinaryImage(data: data))) { error in
            XCTAssertEqual(error as? PatchfinderError, .ambiguousAnchor(IBSSValidateResolver.anchor, count: 2))
        }
    }

    /// Two surviving sites must fail closed. The call-predecessor form is used
    /// here because it has no CFG proof: two canary-form branches sharing one
    /// `__stack_chk_fail` target are already rejected by the brancher count, so
    /// they cannot reach the ambiguity check.
    func testTwoCandidateSitesAreRejected() throws {
        var (data, _) = try canaryEpilogueBytes()
        for site in [0x1000, 0x1040] {
            writeWord(0x9400_0008, site - 4, into: &data) // BL hello
            writeWord(branchIfNotEqual(from: site, to: 0x1100), site, into: &data)
            writeWord(0xAA14_03E0, site + 4, into: &data) // MOV X0,X20
            writeWord(0xA94D_7BFD, site + 8, into: &data) // LDP X29,X30,[SP,#0xD0]
        }
        let image = BinaryImage(data: data)
        XCTAssertThrowsError(try IBSSValidateResolver().resolve(in: image)) { error in
            XCTAssertEqual(
                error as? PatchfinderError,
                .ambiguousCandidate(IBSSValidateResolver.name, offsets: [0x1000, 0x1040])
            )
        }
    }

    /// The pair applies through the guarded applier with an exact pre-image and
    /// is idempotent (already-applied bytes are accepted).
    func testStackCanaryEpilogueGuardedApplyIsIdempotent() throws {
        let (data, site) = try canaryEpilogueBytes()
        let image = BinaryImage(data: data)
        let records = try IBSSValidateResolver().resolve(in: image)
        let first = try GuardedPatchApplier.apply(records, to: image)
        let patched = BinaryImage(data: first.data)
        XCTAssertEqual(try patched.readUInt32(at: site), ARM64.nop)
        XCTAssertEqual(try patched.readUInt32(at: site + 4), ARM64.movX0Zero)
        // Already-applied bytes are accepted and nothing changes again.
        let second = try GuardedPatchApplier.apply(records, to: patched)
        XCTAssertEqual(second.data, first.data)
        // Wrong pre-image (neither original nor replacement) must fail closed.
        var corrupt = data
        corrupt[Int(site)] = 0xFF
        XCTAssertThrowsError(try GuardedPatchApplier.apply(records, to: BinaryImage(data: corrupt)))
    }

    /// The measured 22H390 payloads: the resolver must patch the epilogue
    /// (`B.NE` + `MOV X0,X20`) and leave the `__stack_chk_fail` block alone.
    func testMeasured22H390PayloadsResolveTheEpilogue() throws {
        let root = liter8PrivateFixtureRoot(from: #filePath)
            .appendingPathComponent("offsets/22H390")
        let payloads = [("iBSS.d331p.RELEASE.bin", 0x2C858), ("iBSS.d331.RELEASE.bin", 0x2C84C)]
        let urls = payloads.map { root.appendingPathComponent($0.0) }
        guard urls.allSatisfy({ FileManager.default.fileExists(atPath: $0.path) }) else {
            throw XCTSkip("local 22H390 fixture binaries are absent")
        }
        for (url, (name, site)) in zip(urls, payloads) {
            let records = try IBSSValidateResolver().resolve(in: BinaryImage(contentsOf: url))
            XCTAssertEqual(records.map(\.offset), [UInt64(site), UInt64(site + 4)], name)
            XCTAssertEqual(records.compactMap(\.originalWord), [0x5400_0921, 0xAA14_03E0], name)
        }
    }
}

/// Little-endian word write into a synthetic image buffer.
private func writeWord(_ word: UInt32, _ offset: Int, into data: inout Data) {
    var le = word.littleEndian
    data.replaceSubrange(offset..<offset + 4, with: Data(bytes: &le, count: 4))
}

/// `B.NE` between two offsets inside the same synthetic buffer.
private func branchIfNotEqual(from: Int, to: Int) -> UInt32 {
    // B.cond: 0x54000000 | imm19 << 5 | cond, cond 0b0001 = NE.
    0x5400_0000 | (UInt32(bitPattern: Int32((to - from) / 4)) & 0x7_FFFF) << 5 | 1
}

/// Unconditional `B` between two offsets inside the same synthetic buffer.
private func branch(from: Int, to: Int) -> UInt32 {
    0x1400_0000 | (UInt32(bitPattern: Int32((to - from) / 4)) & 0x03FF_FFFF)
}
