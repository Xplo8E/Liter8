import Foundation
import XCTest
@testable import Liter8Core

/// Exact-build oracles for iOS 27 RC `24A435` on iPhone 11 / n104ap.
///
/// Every manifest binds the clean input SHA-256, each resolved offset with its
/// original and replacement bytes, and the SHA-256 of the complete patched
/// output. Verifying one therefore checks three separate things: that the
/// resolver still selects the same site, that the site still contains the bytes
/// it was recorded with, and that nothing was written outside the declared
/// ranges.
///
/// These scan real firmware, so they sit in the same slow tier as
/// `KernelFixtureTests` and are skipped by `make test`. Run them with
/// `make test-fixtures`. Apple binaries stay out of the repository: point the
/// suite at a local tree with
/// `LITER8_FIXTURE_ROOT=/path/to/private/research make test-fixtures`.
final class ReleaseFixtureTests: XCTestCase {
    private var packageRoot: URL { liter8PackageRoot(from: #filePath) }

    /// These manifests pin the **default** boot-argument literals, so the suite
    /// must not inherit `--serial` from whoever ran it. A developer with
    /// `LITER8_SERIAL=1` exported would otherwise see every iBoot fixture fail
    /// for a reason that has nothing to do with their change.
    override func setUp() {
        super.setUp()
        unsetenv(SerialConsole.environmentKey)
    }

    private func binary(_ name: String, build: String = "24A435") -> URL {
        liter8PrivateFixtureRoot(from: #filePath)
            .appendingPathComponent("offsets/\(build)/\(name)")
    }

    /// `board` defaults to n104ap so every existing call keeps its meaning; a
    /// second board is named explicitly rather than inferred from `build`,
    /// because 22H390 is one IPSW for three boards and the manifests live in
    /// one directory each.
    private func manifest(
        _ name: String,
        build: String = "24A435",
        board: String = "n104ap"
    ) throws -> FixtureManifest {
        try FixtureManifest.load(
            from: packageRoot.appendingPathComponent("fixtures/\(build)/\(board)/\(name)")
        )
    }

    /// fixture file, binary under `offsets/24A435/`, expected record count.
    private static let fixtures: [(String, String, Int)] = [
        ("ibss-n104-24A435.json", "iBSS.n104.RELEASE.bin", 2),
        ("ibss-restore-n104-24A435.json", "iBSS.n104.RELEASE.bin", 5),
        ("ibec-restore-n104-24A435.json", "iBSS.n104.RELEASE.bin", 6),
        ("ibss-ramdisk-n104-24A435.json", "iBSS.n104.RELEASE.bin", 5),
        ("ibss-normal-n104-24A435.json", "iBSS.n104.RELEASE.bin", 5),
        ("ibss-skip-display-n104-24A435.json", "iBSS.n104.RELEASE.bin", 1),
        ("ibec-ignore-pinot-n104-24A435.json", "iBSS.n104.RELEASE.bin", 1),
        ("txm-restore-n104-24A435.json", "txm.iphoneos.release.bin", 6),
        ("txm-boot-n104-24A435.json", "txm.iphoneos.release.bin", 9),
        ("kernel-restore-n104-24A435.json", "kernelcache.release.iphone12b.bin", 20),
        ("kernel-boot-policy-n104-24A435.json", "kernelcache.release.iphone12b.bin", 4),
        ("kernel-sep-n104-24A435.json", "kernelcache.release.iphone12b.bin", 32),
        ("kernel-sandbox-n104-24A435.json", "kernelcache.release.iphone12b.bin", 46),
        ("kernel-valeria-n104-24A435.json", "kernelcache.release.iphone12b.bin", 15),
        ("kernel-credential-manager-n104-24A435.json", "kernelcache.release.iphone12b.bin", 52),
        ("restored-external-n104-24A435.json", "restored_external", 1),
        ("asr-n104-24A435.json", "asr", 1),
        ("coreauthd-n104-24A435.json", "coreauthd", 1),
        ("ctkd-n104-24A435.json", "ctkd", 2),
        ("mobileactivationd-n104-24A435.json", "mobileactivationd", 5),
    ]

    func testEveryReleaseFixtureRediscoversItsSitesAndOutput() throws {
        var checked = 0
        for (fixture, binaryName, expected) in Self.fixtures {
            let url = binary(binaryName)
            guard FileManager.default.fileExists(atPath: url.path) else {
                throw XCTSkip("local 24A435 fixture binary \(binaryName) is absent")
            }
            let records = try manifest(fixture).verify(binaryAt: url)
            XCTAssertEqual(records.count, expected, "\(fixture) record count")
            checked += records.count
        }
        XCTAssertEqual(checked, 219, "every release record must be covered")
    }

    /// The same oracles for `24A437`, the shipping build of the same kernel.
    ///
    /// These are not redundant with the `24A435` set even though every resolved
    /// offset matches: the inputs are different files. `restored_external` and
    /// `asr` genuinely differ between the two builds, so verifying both is what
    /// proves the resolvers tracked the change rather than that the bytes never
    /// moved.
    func testEveryStableFixtureRediscoversItsSitesAndOutput() throws {
        var checked = 0
        for (fixture, binaryName, expected) in Self.fixtures {
            let stableFixture = fixture.replacingOccurrences(of: "24A435", with: "24A437")
            let url = binary(binaryName, build: "24A437")
            guard FileManager.default.fileExists(atPath: url.path) else {
                throw XCTSkip("local 24A437 fixture binary \(binaryName) is absent")
            }
            let records = try manifest(stableFixture, build: "24A437").verify(binaryAt: url)
            XCTAssertEqual(records.count, expected, "\(stableFixture) record count")
            checked += records.count
        }
        XCTAssertEqual(checked, 219, "every stable record must be covered")
    }

    /// The same oracles for iOS 27.2 `24B5084k`.
    ///
    /// Unlike `24A437`, this build is not a rebuild of `24A435`: it carries a
    /// different XNU, its own AppleCredentialManager signature family, and an
    /// iBSS whose boot-argument padding moved off a page boundary. Every one of
    /// the 219 records still resolve, so this suite is what would catch a
    /// resolver being quietly narrowed to fit one of the three builds.
    func testEveryTwoSevenTwoFixtureRediscoversItsSitesAndOutput() throws {
        var checked = 0
        for (fixture, binaryName, expected) in Self.fixtures {
            let name = fixture.replacingOccurrences(of: "24A435", with: "24B5084k")
            let url = binary(binaryName, build: "24B5084k")
            guard FileManager.default.fileExists(atPath: url.path) else {
                throw XCTSkip("local 24B5084k fixture binary \(binaryName) is absent")
            }
            let records = try manifest(name, build: "24B5084k").verify(binaryAt: url)
            XCTAssertEqual(records.count, expected, "\(name) record count")
            checked += records.count
        }
        XCTAssertEqual(checked, 219, "every 27.2 record must be covered")
    }

    func testTFP0ResolverMatchesEverySupportedKernel() throws {
        // Offsets are task conversion, PID zero, kernel map, the shim cave, and
        // the TASK_DYLD_INFO site that now branches into it.
        let cases: [(build: String, offsets: [UInt64], cave: String, branch: String)] = [
            ("24A435", [0x31B6640, 0x36BF37C, 0x31B7FA8, 0x39FD53C, 0x32003F8],
             "6893fed0083145f99f0208ebc10000548893fe9008b547f9df0200f9c80600f9ab0be01788f241f9c80200f988f641f9c80600f9a60be017",
             "51f41f14"),
            ("24A437", [0x31B6640, 0x36BF37C, 0x31B7FA8, 0x39FD53C, 0x32003F8],
             "6893fed0083145f99f0208ebc10000548893fe9008b547f9df0200f9c80600f9ab0be01788f241f9c80200f988f641f9c80600f9a60be017",
             "51f41f14"),
            ("24A446", [0x31B6640, 0x36BF37C, 0x31B7FA8, 0x39FD53C, 0x32003F8],
             "6893fed0083145f99f0208ebc10000548893fe9008b547f9df0200f9c80600f9ab0be01788f241f9c80200f988f641f9c80600f9a60be017",
             "51f41f14"),
            ("24B5084k", [0x32EB87C, 0x37FA368, 0x32ED1E4, 0x3B3D53C, 0x3335880],
             "288bfed0082146f99f0208ebc1000054488bfeb008a540f9df0200f9c80600f9cde0df1788f241f9c80200f988f641f9c80600f9c8e0df17",
             "2f1f2014"),
            ("24B5089g", [0x32EF810, 0x37FEA40, 0x32F1178, 0x3B4153C, 0x333981C],
             "088bfed0082146f99f0208ebc1000054288bfeb008a540f9df0200f9c80600f9b4e0df1788f241f9c80200f988f641f9c80600f9afe0df17",
             "481f2014"),
            ("24B5099f", [0x3207830, 0x3716BA8, 0x3209198, 0x3A5953C, 0x3251854],
             "2891fed0080d46f99f0208ebc10000544891feb0089140f9df0200f9c80600f9c2e0df1788f241f9c80200f988f641f9c80600f9bde0df17",
             "3a1f2014"),
            ("24B5110a", [0x320B830, 0x371AE48, 0x320D198, 0x3A5D53C, 0x3255854],
             "0891fed0080d46f99f0208ebc10000542891feb0089140f9df0200f9c80600f9c2e0df1788f241f9c80200f988f641f9c80600f9bde0df17",
             "3a1f2014"),
            ("24B119", [0x31F28D4, 0x36FE7AC, 0x31F423C, 0x3A3D53C, 0x323C784],
             "c891fed008d545f99f0208ebc1000054e891feb0085940f9df0200f9c80600f98efcdf1788f241f9c80200f988f641f9c80600f989fcdf17",
             "6e032014"),
        ]
        let available = cases.filter {
            let url = binary("kernelcache.release.iphone12b.bin", build: $0.build)
            return FileManager.default.fileExists(atPath: url.path)
        }
        if available.isEmpty { throw XCTSkip("local tfp0 kernel fixtures are absent") }

        for (build, offsets, cave, branch) in available {
            let url = binary("kernelcache.release.iphone12b.bin", build: build)
            let image = try BinaryImage(contentsOf: url)
            let records = try KernelTFP0Resolver.requiredRecords(in: image)
            XCTAssertEqual(records.map(\.offset), offsets, build)
            XCTAssertEqual(
                records.prefix(3).compactMap(\.replacementWord),
                [0xEB1F03FF, ARM64.nop, 0x1400000A],
                build
            )
            // The slide reaches only the kernel task now: the cave tests X20
            // against kernel_task and replays the four stock words otherwise.
            XCTAssertEqual(records[3].replacementBytes.hexadecimalString, cave, build)
            XCTAssertTrue(records[3].originalBytes.allSatisfy { $0 == 0 }, build)
            XCTAssertEqual(records[4].replacementBytes.hexadecimalString, branch, build)
            if build == "24A435" || build == "24A446" {
                try manifest("kernel-tfp0-n104-\(build).json", build: build)
                    .verify(resolved: records, in: image)
            }

            let first = try GuardedPatchApplier.apply(records, to: image)
            let patched = BinaryImage(data: first.data)
            let secondRecords = try KernelTFP0Resolver.requiredRecords(in: patched)
            XCTAssertEqual(secondRecords, records, build)
            let second = try GuardedPatchApplier.apply(secondRecords, to: patched)
            XCTAssertTrue(second.dispositions.values.allSatisfy { $0 == .alreadyApplied }, build)
            XCTAssertEqual(second.data, first.data, build)
        }
    }

    func testTFP0SlideResolverRejectsDamagedPreimage() throws {
        let url = binary("kernelcache.release.iphone12b.bin", build: "24A446")
        guard FileManager.default.fileExists(atPath: url.path) else {
            throw XCTSkip("local 24A446 kernelcache fixture is absent")
        }
        let clean = try BinaryImage(contentsOf: url)
        var damagedPreimage = clean.data
        var nop = ARM64.nop.littleEndian
        withUnsafeBytes(of: &nop) { bytes in
            damagedPreimage.replaceSubrange(0x32003F8..<(0x32003F8 + 4), with: bytes)
        }
        XCTAssertThrowsError(
            try KernelTFP0Resolver.requiredRecords(in: BinaryImage(data: damagedPreimage))
        ) { error in
            guard case let PatchfinderError.invalidPatch(id, _) = error else {
                return XCTFail("unexpected error \(error)")
            }
            XCTAssertEqual(id, "kernel.tfp0.dyld-info-cave")
        }
    }

    /// 27.2 must describe the same operations as the release builds.
    ///
    /// This is the comparison that matters most of the three, because 27.2
    /// genuinely differs: if a resolver silently stopped covering a site on the
    /// newer kernel, the record count alone could still look plausible while the
    /// patch id set had changed.
    func testTwoSevenTwoAndReleaseFixturesDescribeTheSameOperations() throws {
        for (fixture, _, _) in Self.fixtures {
            let name = fixture.replacingOccurrences(of: "24A435", with: "24B5084k")
            let release = try manifest(fixture)
            let newer = try manifest(name, build: "24B5084k")

            XCTAssertEqual(newer.target.build, "24B5084k")
            XCTAssertEqual(newer.target.board, release.target.board)
            XCTAssertEqual(newer.resolver, release.resolver)
            XCTAssertEqual(
                newer.expectedPatches.map(\.id).sorted(),
                release.expectedPatches.map(\.id).sorted(),
                "\(newer.resolver) must cover the same patch ids on 27.2"
            )
            XCTAssertNotNil(newer.expectedOutputSHA256)
            // Every 27.2 input really is a different file. 24A437 shipped some
            // components byte-identical to 24A435, so that build deliberately
            // does not assert this; asserting it here is what proves these
            // manifests were generated from 27.2 and not copied.
            XCTAssertNotEqual(
                newer.sha256, release.sha256,
                "\(newer.resolver) 27.2 input must not be the 24A435 binary"
            )
        }
    }

    /// `24A437` must describe the same operations as `24A435`, on its own bytes.
    ///
    /// Comparing patch IDs rather than offsets is deliberate. These two builds
    /// agree on every offset today, so pinning offsets here would assert a
    /// coincidence of this build pair rather than anything about the resolvers.
    ///
    /// Note what is deliberately *not* asserted: the beta-4 comparison requires
    /// the two inputs to have different digests, and that check would be wrong
    /// here. Apple shipped `24A437` with a byte-identical iBSS/iBEC, TXM and
    /// SPTM, so those manifests legitimately record the same `sha256` as
    /// `24A435`. Only the kernelcache and the two ramdisk binaries differ.
    func testStableAndReleaseFixturesDescribeTheSameOperations() throws {
        for (fixture, _, _) in Self.fixtures {
            let stableFixture = fixture.replacingOccurrences(of: "24A435", with: "24A437")
            let release = try manifest(fixture)
            let stable = try manifest(stableFixture, build: "24A437")

            XCTAssertEqual(stable.target.build, "24A437")
            XCTAssertEqual(stable.target.board, release.target.board)
            XCTAssertEqual(stable.target.component, release.target.component)
            XCTAssertEqual(stable.resolver, release.resolver)
            XCTAssertEqual(
                stable.expectedPatches.map(\.id).sorted(),
                release.expectedPatches.map(\.id).sorted(),
                "\(stable.resolver) must cover the same patch ids on both builds"
            )
            XCTAssertNotNil(
                stable.expectedOutputSHA256,
                "\(stable.resolver) must pin a complete output hash"
            )
        }
    }

    /// The two builds must describe the same operations.
    ///
    /// A release manifest that quietly dropped or gained a record would still
    /// verify on its own binary, so compare the sets rather than only the
    /// counts. Offsets and bytes are deliberately not compared: those are
    /// expected to move, and pinning them here would recreate the fixed-offset
    /// tables the resolvers exist to replace.
    func testReleaseAndBeta4FixturesDescribeTheSameOperations() throws {
        let releaseRoot = packageRoot.appendingPathComponent("fixtures/24A435/n104ap")
        let betaRoot = packageRoot.appendingPathComponent("fixtures/24A5390f/n104ap")
        let fileManager = FileManager.default

        let releaseFiles = try fileManager.contentsOfDirectory(atPath: releaseRoot.path)
            .filter { $0.hasSuffix(".json") && !$0.hasPrefix("kernel-tfp0-") }
        let betaFiles = try fileManager.contentsOfDirectory(atPath: betaRoot.path)
            .filter { $0.hasSuffix(".json") }
        XCTAssertEqual(releaseFiles.count, betaFiles.count)

        var betaByResolver: [String: FixtureManifest] = [:]
        for file in betaFiles {
            let loaded = try FixtureManifest.load(from: betaRoot.appendingPathComponent(file))
            betaByResolver[loaded.resolver] = loaded
        }

        for file in releaseFiles {
            let release = try FixtureManifest.load(from: releaseRoot.appendingPathComponent(file))
            let beta = try XCTUnwrap(
                betaByResolver[release.resolver],
                "no beta-4 fixture for resolver \(release.resolver)"
            )
            XCTAssertEqual(release.target.build, "24A435")
            XCTAssertEqual(release.target.board, beta.target.board)
            XCTAssertEqual(release.target.component, beta.target.component)
            XCTAssertEqual(
                release.expectedPatches.map(\.id).sorted(),
                beta.expectedPatches.map(\.id).sorted(),
                "\(release.resolver) must cover the same patch ids on both builds"
            )
            XCTAssertNotNil(
                release.expectedOutputSHA256,
                "\(release.resolver) must pin a complete output hash"
            )
            XCTAssertNotEqual(
                release.sha256, beta.sha256,
                "\(release.resolver) release input must not be the beta-4 binary"
            )
        }
    }
}

/// 22H390 (iOS 18.7.12) exact-build oracles for the two d331 boards.
///
/// Separate from `ReleaseFixtureTests` only to keep each class small; it uses
/// the same loader layout (`fixtures/<build>/<board>/`, binaries under
/// `offsets/<build>/`) and the same `FixtureManifest` verification chain.
/// See `fixtures/22H390/README.md` for the patch-ID diff against n104 24A435.
final class Release22H390FixtureTests: XCTestCase {
    private var packageRoot: URL { liter8PackageRoot(from: #filePath) }

    /// Same guard as `ReleaseFixtureTests` and for the same reason: a separate
    /// `XCTestCase` does not inherit the sibling's `setUp`, and these manifests
    /// also pin the **default** boot-argument literals. Without this, an
    /// exported `LITER8_SERIAL=1` changes the literal the resolver derives and
    /// a regeneration run would pin `serial=3` into the committed oracle.
    override func setUp() {
        super.setUp()
        unsetenv(SerialConsole.environmentKey)
    }

    private func binary(_ name: String, build: String) -> URL {
        liter8PrivateFixtureRoot(from: #filePath)
            .appendingPathComponent("offsets/\(build)/\(name)")
    }

    private func manifest(_ name: String, build: String, board: String) throws -> FixtureManifest {
        try FixtureManifest.load(
            from: packageRoot.appendingPathComponent("fixtures/\(build)/\(board)/\(name)")
        )
    }

    // MARK: - 22H390 (iOS 18.7.12, iPhone11,6 / iPhone11,4)

    /// One board's 22H390 fixture set.
    ///
    /// Both d331 boards carry the same plan names in their own directory tree,
    /// but only the kernel and userland inputs are shared: the iBoot payloads
    /// are different binaries with different offsets (see
    /// `testTheTwoD331BoardsShareOneKernelcacheAndDifferInIBoot`).
    private struct BoardFixtureSet {
        let board: String
        let build: String
        let device: String
        let kernelBinary: String
        let iBootBinary: String
        /// (fixture file, cached kernel plan, expected record count)
        let kernel: [(file: String, plan: KernelFixturePlan, records: Int)]
        /// (fixture file, payload under `offsets/<build>/`, expected count)
        let other: [(file: String, binary: String, records: Int)]
    }

    private static func board(
        _ board: String, device: String, iBoot: String
    ) -> BoardFixtureSet {
        let name: (String) -> String = { "\($0)-\(board)-22H390.json" }
        return BoardFixtureSet(
            board: board,
            build: "22H390",
            device: device,
            kernelBinary: "kernelcache.release.iphone11.bin",
            iBootBinary: iBoot,
            kernel: [
                (name("kernel-restore"), .restore, 22),
                (name("kernel-ppl-trust-cache"), .pplTrustCache, 1),
                (name("kernel-boot-policy"), .bootPolicy, 4),
                (name("kernel-exception-port"), .exceptionPort, 1),
                (name("kernel-credential-manager"), .credentialManager, 50),
                (name("kernel-sandbox-public"), .compatibilitySandbox, 11),
                (name("kernel-vm-fault-cs-bypass"), .vmFaultCSBypass, 1),
                (name("kernel-aks"), .aks, 22),
                (name("kernel-sep"), .sep, 29),
                (name("kernel-sep-silence"), .sepSilence, 7),
                (name("kernel-valeria"), .valeria, 15),
                (name("kernel-mount-suid"), .mountSuid, 3),
                (name("kernel-exec-setuid"), .execSetuid, 77),
                (name("kernel-tfp0"), .tfp0, 5),
                (name("kernel-diagnostic"), .diagnostic, 44),
                (name("kernel-boot-jit"), .bootJIT, 214),
            ],
            other: [
                (name("ibss-validate"), iBoot, 2),
                (name("ibss-bootargs"), iBoot, 3),
                (name("ibss-normal"), iBoot, 5),
                (name("ibss-restore"), iBoot, 5),
                (name("ibss-ramdisk"), iBoot, 5),
                // 3, not 6: d331 iBEC takes no boot-args record (IBECRestoreResolver,
                // "Deliberately no boot-argument record on iBEC"). n104 does, hence 6 there.
                (name("ibec-restore"), iBoot, 3),
                (name("restored-external"), "restored_external", 1),
                (name("asr"), "asr", 1),
                (name("coreauthd"), "coreauthd", 1),
                (name("ctkd"), "ctkd", 2),
                (name("mobileactivationd"), "mobileactivationd", 5),
                (name("commcenter"), "CommCenter", 3),
            ]
        )
    }

    private static let boards22H390 = [
        board("d331pap", device: "iPhone XS Max", iBoot: "iBSS.d331p.RELEASE.bin"),
        board("d331ap", device: "iPhone XS", iBoot: "iBSS.d331.RELEASE.bin"),
    ]

    /// The same oracle chain the n104 tiers use, on the 18.7.12 inputs.
    ///
    /// The kernel templates share one 58 MB scan: `KernelFixtureStore` keys on
    /// (build, board, path), and both d331 boards read the same kernelcache
    /// file, so the key names the build's kernel profile rather than a board.
    func testEvery22H390FixtureRediscoversItsSitesAndOutput() async throws {
        let kernelURL = binary("kernelcache.release.iphone11.bin", build: "22H390")
        guard FileManager.default.fileExists(atPath: kernelURL.path) else {
            throw XCTSkip("local 22H390 fixture binaries are absent")
        }
        // One kernelcache serves all three boards of this IPSW; the kernel
        // resolver profile for the build is named d331 for that reason.
        let identity = KernelFixtureIdentity(
            build: "22H390", board: "d331", binaryPath: kernelURL.path
        )
        let snapshot = try await KernelFixtureStore.shared.snapshot(for: identity)
        var checked = 0
        for set in Self.boards22H390 {
            for row in set.kernel {
                let records = try await KernelFixtureStore.shared.records(
                    for: row.plan, fixture: identity
                )
                try manifest(row.file, build: set.build, board: set.board)
                    .verify(resolved: records, in: snapshot.image)
                XCTAssertEqual(records.count, row.records, row.file)
                checked += records.count
            }
            for row in set.other {
                let url = binary(row.binary, build: set.build)
                guard FileManager.default.fileExists(atPath: url.path) else {
                    XCTFail("missing 22H390 fixture binary \(row.binary)")
                    continue
                }
                let records = try manifest(row.file, build: set.build, board: set.board)
                    .verify(binaryAt: url)
                XCTAssertEqual(records.count, row.records, row.file)
                checked += records.count
            }
        }
        XCTAssertEqual(checked, 1084, "every 22H390 record must be covered")
    }

    /// One kernelcache, two iBoot payloads - asserted, not assumed.
    ///
    /// The kernel, the root filesystem and the restore ramdisk are shared by
    /// both d331 boards, so those manifests must agree byte for byte apart from
    /// the board and device they name. The iBoot payloads are different
    /// binaries (d331p vs d331, one word of the boot-args `add` replacement and
    /// twelve bytes of layout apart), so their manifests must not agree - that
    /// is why the two fixture directories exist and why neither may be copied
    /// from the other.
    func testTheTwoD331BoardsShareOneKernelcacheAndDifferInIBoot() throws {
        let fileManager = FileManager.default
        let papRoot = packageRoot.appendingPathComponent("fixtures/22H390/d331pap")
        let apRoot = packageRoot.appendingPathComponent("fixtures/22H390/d331ap")

        func planFiles(_ root: URL) throws -> [String] {
            try fileManager.contentsOfDirectory(atPath: root.path)
                .filter { $0.hasSuffix(".json") }
                .sorted()
        }
        let papFiles = try planFiles(papRoot)
        let apFiles = try planFiles(apRoot)
        XCTAssertFalse(papFiles.isEmpty, "the 22H390 fixture set is missing")
        // The file name carries the board, so compare the plan it names.
        func plan(_ file: String, board: String) -> String {
            file.replacingOccurrences(of: "-\(board)-22H390.json", with: "")
        }
        XCTAssertEqual(
            papFiles.map { plan($0, board: "d331pap") },
            apFiles.map { plan($0, board: "d331ap") },
            "both boards must carry the same plan set"
        )

        for (papFile, apFile) in zip(papFiles, apFiles) {
            let file = plan(papFile, board: "d331pap")
            let pap = try FixtureManifest.load(from: papRoot.appendingPathComponent(papFile))
            let ap = try FixtureManifest.load(from: apRoot.appendingPathComponent(apFile))
            XCTAssertEqual(pap.target.build, "22H390", file)
            XCTAssertEqual(ap.target.build, "22H390", file)
            XCTAssertEqual(pap.target.board, "d331pap", file)
            XCTAssertEqual(ap.target.board, "d331ap", file)
            // iPhone11,6 is the XS Max and iPhone11,4 the XS: a shared device
            // string would mislabel one of them.
            XCTAssertEqual(pap.target.device, "iPhone XS Max", file)
            XCTAssertEqual(ap.target.device, "iPhone XS", file)

            if file.hasPrefix("ibss-") || file.hasPrefix("ibec-") {
                XCTAssertNotEqual(
                    pap.sha256, ap.sha256,
                    "\(file): the two boards ship different iBoot binaries"
                )
                XCTAssertNotEqual(
                    pap.expectedOutputSHA256, ap.expectedOutputSHA256,
                    "\(file): different input, different output"
                )
                continue
            }

            XCTAssertEqual(pap.sha256, ap.sha256, "\(file): shared input bytes")
            XCTAssertEqual(pap.expectedSize, ap.expectedSize, file)
            XCTAssertEqual(pap.resolver, ap.resolver, file)
            XCTAssertEqual(pap.expectedOutputSHA256, ap.expectedOutputSHA256, file)
            XCTAssertEqual(
                pap.expectedPatches.map(\.id), ap.expectedPatches.map(\.id), file
            )
            XCTAssertEqual(
                pap.expectedPatches.map(\.offset), ap.expectedPatches.map(\.offset), file
            )
            XCTAssertEqual(
                pap.expectedPatches.map(\.originalBytes),
                ap.expectedPatches.map(\.originalBytes),
                file
            )
            XCTAssertEqual(
                pap.expectedPatches.map(\.replacementBytes),
                ap.expectedPatches.map(\.replacementBytes),
                file
            )
        }
    }

    /// The composed 22H390 plan has no per-plan fixture, so this oracle pins
    /// its exact record count and proves the whole set passes the guarded
    /// applier's overlap and preimage preflight on the real kernelcache.
    func test22H390BootSEPTFP0ComposesAndAppliesAllRecords() async throws {
        let kernelURL = binary("kernelcache.release.iphone11.bin", build: "22H390")
        guard FileManager.default.fileExists(atPath: kernelURL.path) else {
            throw XCTSkip("local 22H390 kernelcache fixture is absent")
        }
        let identity = KernelFixtureIdentity(
            build: "22H390", board: "d331", binaryPath: kernelURL.path
        )
        let snapshot = try await KernelFixtureStore.shared.snapshot(for: identity)
        let records = try KernelBootWithSEPTFP0Resolver().resolve(in: snapshot.image)
        XCTAssertEqual(records.count, 279)
        XCTAssertEqual(
            records.suffix(5).map(\.id), [
                "kernel.tfp0.task-conversion",
                "kernel.tfp0.pid-zero",
                "kernel.tfp0.kernel-map",
                "kernel.tfp0.dyld-info-cave",
                "kernel.tfp0.dyld-info-slide-scoped",
            ]
        )
        let applied = try GuardedPatchApplier.apply(records, to: snapshot.image)
        XCTAssertEqual(applied.dispositions.count, 279)
        XCTAssertTrue(applied.dispositions.values.allSatisfy { $0 == .applied })
    }

    /// The composed 22H390 hybrid plan (`boot-hybrid-sep`) composes `boot-sep`
    /// (with `KernelHybridAKSPassthroughResolver` replacing the handle-0-only
    /// AKS shim) with `KernelHybridSandboxResolver` (`eval-allow`,
    /// `skip-syscall-masks`, and `skip-container-upcall`),
    /// `KernelHybridSharedRegionResolver` (`create-size` and `exception-bounds`),
    /// `KernelHybridMachMsgResolver` verification,
    /// `KernelHybridMachPortGuardResolver` (`connection-port-construct` and
    /// `connection-port-copyout`), and `KernelHybridSysctlResolver` with strictly
    /// disjoint patch sites and idempotent re-application.
    func test22H390BootHybridSEPComposesAndAppliesAllRecords() async throws {
        let kernelURL = binary("kernelcache.release.iphone11.bin", build: "22H390")
        guard FileManager.default.fileExists(atPath: kernelURL.path) else {
            throw XCTSkip("local 22H390 kernelcache fixture is absent")
        }
        let identity = KernelFixtureIdentity(
            build: "22H390", board: "d331", binaryPath: kernelURL.path
        )
        let snapshot = try await KernelFixtureStore.shared.snapshot(for: identity)
        let machMsgRecords = try KernelHybridMachMsgResolver().resolve(in: snapshot.image)
        XCTAssertTrue(machMsgRecords.isEmpty)

        let records = try KernelBootHybridSEPResolver().resolve(in: snapshot.image)
        // 2115 before Round 12, plus 64 records from KernelHybridWakeGestureResolver
        // (63-word cave shim + 1 dispatch hook), 7 from the
        // KernelHybridIOSurfaceTransactionResolver signaled-only eviction check,
        // and 15 inlined developer_mode_state byte checks from
        // KernelHybridDeveloperModeResolver, 22 from KernelHybridFairPlayCreateResolver,
        // and 97 from KernelHybridFairPlayAOCPQueryResolver, and 76 from
        // KernelHybridPPMResolver (75-word cave shim + 1 externalMethod hook).
        // 2320 + 76 = 2396, re-verified against the 22H390 kernelcache.
        XCTAssertEqual(records.count, 2396)
        XCTAssertEqual(Set(records.map(\.offset)).count, records.count)
        let ids = Set(records.map(\.id))
        for requiredID in [
            "kernel.hybrid-sandbox.eval-allow",
            "kernel.hybrid-sandbox.skip-syscall-masks",
            "kernel.hybrid-sandbox.skip-container-upcall",
            "kernel.hybrid-shared-region.create-size",
            "kernel.hybrid-shared-region.exception-bounds",
            "kernel.hybrid-mach-port-guard.connection-port-construct",
            "kernel.hybrid-mach-port-guard.connection-port-copyout",
            "kernel.hybrid-skywalk-schema.init.csm-ver",
            "kernel.hybrid-skywalk-sysctls.init.keepinit",
            "kernel.hybrid-skywalk-pbufpool.md-type-default",
            "kernel.hybrid-priv-grant.hook",
            "kernel.hybrid-iosurface-shared.alloc-size",
            "kernel.hybrid-iosurface-shared.map-slot-size",
            "kernel.hybrid-iosurface-transaction.external-method-hook",
            "kernel.hybrid-iosurface-transaction.get-trap-hook",
            "kernel.hybrid-iosurface-transaction.surface-free-hook",
            "kernel.hybrid-battery-pack.aba-metaclass-ctor",
            "kernel.hybrid-battery-pack.batterydata-virtualtemp",
            "kernel.hybrid-haptics.temp-reporter-metaclass-ctor",
            "kernel.hybrid-workloop-flag.shim.0",
            "kernel.hybrid-devmotion.prepare-hook",
            "kernel.hybrid-wake-gesture.dispatch-hook",
            "kernel.hybrid-fairplay-aocp.site-a",
            "kernel.hybrid-fairplay-aocp.site-b",
            "kernel.hybrid-ppm.external-method-hook",
            "kernel.hybrid-vm-flags.mach-vm-allocate-kernel",
        ] {
            XCTAssertTrue(ids.contains(requiredID), "missing \(requiredID)")
        }
        let applied = try GuardedPatchApplier.apply(records, to: snapshot.image)
        XCTAssertEqual(applied.dispositions.count, 2396)
        XCTAssertTrue(applied.dispositions.values.allSatisfy { $0 == .applied })

        // Verify SHARED_REGION_BASE_ARM64 (immediately following create-size) stayed untouched.
        let createSizeRecord = try XCTUnwrap(
            records.first(where: { $0.id == "kernel.hybrid-shared-region.create-size" })
        )
        let patchedImage = BinaryImage(data: applied.data)
        XCTAssertEqual(try patchedImage.readUInt32(at: createSizeRecord.offset + 4) & 0xFFFF_FFE0, 0xB261_07E0)

        let reapplied = try GuardedPatchApplier.apply(records, to: patchedImage)
        XCTAssertEqual(reapplied.data, applied.data)
        for record in records where record.originalBytes != record.replacementBytes {
            XCTAssertEqual(reapplied.dispositions[record.id], .alreadyApplied, record.id)
        }
    }

    /// The DeviceTree plans have no `FixtureManifest` record model, so their
    /// oracle is the whole artifact.
    ///
    /// These four digests are what `liter8 apply devicetree <plan> <in> <out>`
    /// writes, which is the same call `make_cfw.py` and `boot_artifacts.py`
    /// make. Binding input IM4P digest to output IM4P digest catches a
    /// resolver or serializer change that leaves the property list intact but
    /// moves a byte, which no patch-ID list would see. Applying twice from the
    /// same input is also asserted, so a non-deterministic serializer fails.
    private struct DeviceTreeOracle {
        let board: String
        let plan: DeviceTreePatchPlan
        let inputSHA256: String
        let outputSHA256: String
    }

    private static let deviceTreeOracle = [
        DeviceTreeOracle(
            board: "d331pap", plan: .restore,
            inputSHA256: "5766fb0ac2f8e18294c475dea652b155b96e798ca5dd618ce669b22092d89ab7",
            outputSHA256: "84eb96969eea7d3755eff963bc7f94cd0aca52ed0a5dbd8b9568f848f92b50f3"
        ),
        DeviceTreeOracle(
            board: "d331pap", plan: .normal,
            inputSHA256: "5766fb0ac2f8e18294c475dea652b155b96e798ca5dd618ce669b22092d89ab7",
            outputSHA256: "ca37f18714ec04911e9e6114849ccfb790c22334ad7a0c91d7856e8cc4c9c88e"
        ),
        DeviceTreeOracle(
            board: "d331ap", plan: .restore,
            inputSHA256: "3351aa7271f2200598d781b1dbd31fbaf96cf89565c52862961bc94f1a7d9cca",
            outputSHA256: "3a085b5a94e91a5f7335cac53d817fb2a64c329d208bc8b916c4007796334b5d"
        ),
        DeviceTreeOracle(
            board: "d331ap", plan: .normal,
            inputSHA256: "3351aa7271f2200598d781b1dbd31fbaf96cf89565c52862961bc94f1a7d9cca",
            outputSHA256: "3fe6858c1416b9c8bcf8ef1639beeb6961617ebb4cbfe47a92a6d97c492a6c29"
        ),
    ]

    func testEvery22H390DeviceTreeArtifactReproducesItsOutputDigest() throws {
        for row in Self.deviceTreeOracle {
            let url = binary("DeviceTree.\(row.board).im4p", build: "22H390")
            guard FileManager.default.fileExists(atPath: url.path) else {
                throw XCTSkip("local 22H390 DeviceTree \(row.board) is absent")
            }
            let artifact = try FirmwareArtifact(contentsOf: url)
            XCTAssertEqual(
                FixtureManifest.digest(of: try Data(contentsOf: url)), row.inputSHA256, row.board
            )
            for attempt in 1...2 {
                let result = try DeviceTreePatcher.patch(
                    artifact.payload, plan: row.plan
                )
                let encoded = try artifact.encoded(
                    replacingPayloadWith: result.data,
                    preservingCompression: false
                )
                XCTAssertEqual(
                    FixtureManifest.digest(of: encoded), row.outputSHA256,
                    "\(row.board) \(row.plan.rawValue) attempt \(attempt)"
                )
            }
        }
    }
}
