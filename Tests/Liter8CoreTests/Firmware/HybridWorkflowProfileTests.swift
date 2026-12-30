import Foundation
import Testing
@testable import Liter8Core

@Suite("HybridWorkflowProfile")
struct HybridWorkflowProfileTests {
    private static let curatedID = "iphone11,6-d331pap-22H390+24B156"
    private static let bootLaunchdSHA256 =
        "e2323c09df447b6d57bc3d9132be82f7186af167a656921212ca9880e29dea06"
    private static let userlandLaunchdSHA256 =
        "0776cff26027264644dbf7a36049e8bc9c10fa296a787d1c62f174ccccaf40d3"
    private static let userlandLaunchdCacheSHA256 =
        "6f354c7a3e47c45ac08b59c38b97193d1a261e05944f9bfa4ca406663dc7a0cf"

    @Test func curatedProfileMetadataAndCodableRoundTrip() throws {
        let hybrid = try #require(
            HybridWorkflowRegistry.profiles.first { $0.id == Self.curatedID }
        )

        #expect(hybrid.bootProfileID == "iphone11,6-d331pap-22H390")
        #expect(hybrid.userlandProfileID == "iphone12,5-d431ap-24B156")
        #expect(hybrid.validationState == .reviewed)
        #expect(hybrid.kernelPlanName == "boot-hybrid-sep")
        #expect(hybrid.requiresCryptexPrebootStaging)
        #expect(hybrid.requiresDonorGraphicsOverlay)
        #expect(!hybrid.unverifiedSubsystems.isEmpty)

        let data = try JSONEncoder().encode(hybrid)
        let decoded = try JSONDecoder().decode(HybridWorkflowProfile.self, from: data)
        #expect(decoded == hybrid)
    }

    @Test func curatedLookupWorksWithoutExperimentalAndRequiresExplicitBoardsOnMultiBoardIPSWs() throws {
        let bootMultiBoard = try multiBoard22H390Identity()
        let userlandMultiBoard = try multiBoard24B156Identity()

        // Standalone donor d431ap 24B156 remains .experimental (not promoted by the hybrid pair).
        #expect(
            DeviceWorkflowRegistry.profile(
                for: userlandMultiBoard,
                includeExperimental: false,
                board: "d431ap"
            ) == nil
        )

        // Default (includeExperimental: false) resolves the .reviewed hybrid pair with explicit boards.
        let reviewedDefault = HybridWorkflowRegistry.profile(
            bootIdentity: bootMultiBoard,
            userlandIdentity: userlandMultiBoard,
            bootBoard: "d331pap",
            userlandBoard: "d431ap"
        )
        #expect(reviewedDefault?.id == Self.curatedID)
        #expect(reviewedDefault?.validationState == .reviewed)

        // Multi-board IPSWs without explicit board disambiguation must fail closed.
        #expect(
            HybridWorkflowRegistry.profile(
                bootIdentity: bootMultiBoard,
                userlandIdentity: userlandMultiBoard,
                includeExperimental: true
            ) == nil
        )
        #expect(
            HybridWorkflowRegistry.profile(
                bootIdentity: bootMultiBoard,
                userlandIdentity: userlandMultiBoard,
                includeExperimental: true,
                bootBoard: "d331pap"
            ) == nil
        )
        #expect(
            HybridWorkflowRegistry.profile(
                bootIdentity: bootMultiBoard,
                userlandIdentity: userlandMultiBoard,
                includeExperimental: true,
                userlandBoard: "d431ap"
            ) == nil
        )

        // Multi-board IPSW with one unprofiled board + one profiled board still requires --board.
        let mixedUnprofiledBoot = try parseIdentity(
            productVersion: "18.7.12",
            build: "22H390",
            productTypes: ["iPhone11,2", "iPhone11,6"],
            identities: [
                ("d321ap", "0x8020", "0x0E"),
                ("d331pap", "0x8020", "0x1A"),
            ]
        )
        #expect(
            HybridWorkflowRegistry.profile(
                bootIdentity: mixedUnprofiledBoot,
                userlandIdentity: userlandMultiBoard,
                includeExperimental: true,
                userlandBoard: "d431ap"
            ) == nil
        )

        let resolved = HybridWorkflowRegistry.profile(
            bootIdentity: bootMultiBoard,
            userlandIdentity: userlandMultiBoard,
            includeExperimental: true,
            bootBoard: "d331pap",
            userlandBoard: "d431ap"
        )
        #expect(resolved?.id == Self.curatedID)
        #expect(resolved?.validationState == .reviewed)

        // Single-board IPSWs work without experimental opt-in or board arguments.
        let singleBoot = try parseIdentity(
            productVersion: "18.7.12",
            build: "22H390",
            productTypes: ["iPhone11,6"],
            identities: [("d331pap", "0x8020", "0x1A")]
        )
        let singleUserland = try parseIdentity(
            productVersion: "27.2.1",
            build: "24B156",
            productTypes: ["iPhone12,5"],
            identities: [("d431ap", "0x8030", "0x02")]
        )
        #expect(
            HybridWorkflowRegistry.profile(
                bootIdentity: singleBoot,
                userlandIdentity: singleUserland
            )?.id == Self.curatedID
        )
        #expect(
            HybridWorkflowRegistry.profile(
                bootIdentity: singleBoot,
                userlandIdentity: singleUserland,
                includeExperimental: true
            )?.id == Self.curatedID
        )
    }

    @Test func curatedLookupRejectsWrongBoardsUnprofiledBuildsAndMismatchedPairs() throws {
        let bootMultiBoard = try multiBoard22H390Identity()
        let userlandMultiBoard = try multiBoard24B156Identity()

        // Wrong boot board (d331ap instead of d331pap).
        #expect(
            HybridWorkflowRegistry.profile(
                bootIdentity: bootMultiBoard,
                userlandIdentity: userlandMultiBoard,
                includeExperimental: true,
                bootBoard: "d331ap",
                userlandBoard: "d431ap"
            ) == nil
        )

        // Wrong userland board (d421ap instead of d431ap).
        #expect(
            HybridWorkflowRegistry.profile(
                bootIdentity: bootMultiBoard,
                userlandIdentity: userlandMultiBoard,
                includeExperimental: true,
                bootBoard: "d331pap",
                userlandBoard: "d421ap"
            ) == nil
        )

        // Nonexistent board.
        #expect(
            HybridWorkflowRegistry.profile(
                bootIdentity: bootMultiBoard,
                userlandIdentity: userlandMultiBoard,
                includeExperimental: true,
                bootBoard: "n104ap",
                userlandBoard: "d431ap"
            ) == nil
        )

        // Unprofiled boot build.
        let unprofiledBoot = try parseIdentity(
            productVersion: "18.7.99",
            build: "22H999",
            productTypes: ["iPhone11,6"],
            identities: [("d331pap", "0x8020", "0x1A")]
        )
        #expect(
            HybridWorkflowRegistry.profile(
                bootIdentity: unprofiledBoot,
                userlandIdentity: userlandMultiBoard,
                includeExperimental: true,
                bootBoard: "d331pap",
                userlandBoard: "d431ap"
            ) == nil
        )

        // Unprofiled userland build.
        let unprofiledUserland = try parseIdentity(
            productVersion: "27.2.99",
            build: "24B999",
            productTypes: ["iPhone12,5"],
            identities: [("d431ap", "0x8030", "0x02")]
        )
        #expect(
            HybridWorkflowRegistry.profile(
                bootIdentity: bootMultiBoard,
                userlandIdentity: unprofiledUserland,
                includeExperimental: true,
                bootBoard: "d331pap",
                userlandBoard: "d431ap"
            ) == nil
        )

        // Profiled build that is not part of any curated hybrid pair (24B119 d431ap).
        let unpaired24B119 = try parseIdentity(
            productVersion: "27.2",
            build: "24B119",
            productTypes: ["iPhone12,3", "iPhone12,5"],
            identities: [
                ("d421ap", "0x8030", "0x06"),
                ("d431ap", "0x8030", "0x02"),
            ]
        )
        #expect(
            HybridWorkflowRegistry.profile(
                bootIdentity: bootMultiBoard,
                userlandIdentity: unpaired24B119,
                includeExperimental: true,
                bootBoard: "d331pap",
                userlandBoard: "d431ap"
            ) == nil
        )

        // Swapped boot and userland identities must fail closed.
        #expect(
            HybridWorkflowRegistry.profile(
                bootIdentity: userlandMultiBoard,
                userlandIdentity: bootMultiBoard,
                includeExperimental: true,
                bootBoard: "d431ap",
                userlandBoard: "d331pap"
            ) == nil
        )
    }

    @Test func resolveProfilesEnforcesDualGuardSeparationAndRejectsMissingIDs() throws {
        let hybrid = try #require(
            HybridWorkflowRegistry.profiles.first { $0.id == Self.curatedID }
        )
        let (boot, userland) = try HybridWorkflowRegistry.resolveProfiles(for: hybrid)

        #expect(boot.id == "iphone11,6-d331pap-22H390")
        #expect(boot.build == "22H390")
        #expect(boot.chipID == 0x8020)
        #expect(boot.boardID == 0x1A)
        #expect(boot.launchdSHA256 == Self.bootLaunchdSHA256)

        #expect(userland.id == "iphone12,5-d431ap-24B156")
        #expect(userland.build == "24B156")
        #expect(userland.deviceClass == "d431ap")
        #expect(userland.launchdSHA256 == Self.userlandLaunchdSHA256)
        #expect(userland.launchdCacheSHA256 == Self.userlandLaunchdCacheSHA256)
        #expect(userland.launchdCacheDaemonCount == 732)
        #expect(userland.setupControllerMethodCount == 64)
        #expect(boot.launchdSHA256 != userland.launchdSHA256)

        let missingBoot = HybridWorkflowProfile(
            id: "missing-boot",
            bootProfileID: "iphone11,6-d331pap-000000",
            userlandProfileID: userland.id,
            kernelPlanName: "boot-hybrid-sep",
            requiresCryptexPrebootStaging: true,
            requiresDonorGraphicsOverlay: true,
            unverifiedSubsystems: []
        )
        #expect(throws: PatchfinderError.self) {
            try HybridWorkflowRegistry.resolveProfiles(for: missingBoot)
        }

        let missingUserland = HybridWorkflowProfile(
            id: "missing-userland",
            bootProfileID: boot.id,
            userlandProfileID: "iphone12,5-d431ap-000000",
            kernelPlanName: "boot-hybrid-sep",
            requiresCryptexPrebootStaging: true,
            requiresDonorGraphicsOverlay: true,
            unverifiedSubsystems: []
        )
        #expect(throws: PatchfinderError.self) {
            try HybridWorkflowRegistry.resolveProfiles(for: missingUserland)
        }

        let selfPaired = HybridWorkflowProfile(
            id: "self-paired",
            bootProfileID: boot.id,
            userlandProfileID: boot.id,
            kernelPlanName: "boot-hybrid-sep",
            requiresCryptexPrebootStaging: true,
            requiresDonorGraphicsOverlay: true,
            unverifiedSubsystems: []
        )
        #expect(throws: PatchfinderError.self) {
            try HybridWorkflowRegistry.resolveProfiles(for: selfPaired)
        }
    }

    @Test func loadHybridSplitsBootAndUserlandContextsAndRoundTripsJSON() throws {
        let hybrid = try #require(
            HybridWorkflowRegistry.profiles.first { $0.id == Self.curatedID }
        )
        let bootSource = try makeFirmwareDirectory(
            productVersion: "18.7.12",
            build: "22H390",
            productTypes: ["iPhone11,2", "iPhone11,4", "iPhone11,6"],
            identities: [
                makeIdentity(
                    variant: "Research Developer Erase Install (IPSW)",
                    deviceClass: "d331pap",
                    chipID: "0x8020",
                    boardID: "0x1A",
                    manifest: bootManifest(osPath: "research-boot-os.dmg.aea")
                ),
                makeIdentity(
                    variant: "Developer Erase Install (IPSW)",
                    deviceClass: "d331pap",
                    chipID: "0x8020",
                    boardID: "0x1A",
                    manifest: bootManifest(osPath: "094-32673-046.dmg.aea")
                ),
                makeIdentity(
                    variant: "Developer Erase Install (IPSW)",
                    deviceClass: "d331ap",
                    chipID: "0x8020",
                    boardID: "0x0A",
                    manifest: bootManifest(osPath: "094-32673-046.dmg.aea")
                ),
            ]
        )
        defer { try? FileManager.default.removeItem(at: bootSource) }

        let userlandSource = try makeFirmwareDirectory(
            productVersion: "27.2.1",
            build: "24B156",
            productTypes: ["iPhone12,3", "iPhone12,5"],
            identities: [
                makeIdentity(
                    variant: "Developer Upgrade Install (IPSW)",
                    deviceClass: "d431ap",
                    chipID: "0x8030",
                    boardID: "0x02",
                    manifest: [
                        "OS": componentEntry("upgrade-os.dmg.aea"),
                    ]
                ),
                makeIdentity(
                    variant: "Developer Erase Install (IPSW)",
                    deviceClass: "d421ap",
                    chipID: "0x8030",
                    boardID: "0x06",
                    manifest: [
                        "OS": componentEntry("d421-os.dmg.aea"),
                    ]
                ),
                makeIdentity(
                    variant: "Developer Erase Install (IPSW)",
                    deviceClass: "d431ap",
                    chipID: "0x8030",
                    boardID: "0x02",
                    manifest: [
                        "OS": componentEntry("043-99001-001.dmg.aea"),
                        "Cryptex1,SystemOS": componentEntry("043-99002-002.dmg.aea"),
                        "Cryptex1,AppOS": componentEntry("043-99003-003.dmg"),
                    ]
                ),
            ]
        )
        defer { try? FileManager.default.removeItem(at: userlandSource) }

        let context = try FirmwareWorkflowContext.loadHybrid(
            hybridProfile: hybrid,
            bootSourceRoot: bootSource,
            userlandSourceRoot: userlandSource,
            serialConsole: true
        )

        #expect(context.schema == FirmwareWorkflowContext.schemaVersion)
        #expect(context.profileID == "iphone11,6-d331pap-22H390")
        #expect(context.build == "22H390")
        #expect(context.productType == "iPhone11,6")
        #expect(context.deviceClass == "d331pap")
        #expect(context.sourceRoot == bootSource.standardizedFileURL.path)
        #expect(context.components["OS"] == "094-32673-046.dmg.aea")
        #expect(context.tss == FirmwareTSSIdentity(
            productType: "iPhone11,6",
            deviceClass: "d331pap",
            boardID: 0x1A,
            chipID: 0x8020,
            build: "22H390",
            productVersion: "18.7.12"
        ))
        #expect(context.bootPlan.preservesIM4PCompression)
        #expect(context.bootPlan.normalBootUsesStaticTrustCache)
        #expect(context.bootArguments.restore.hasSuffix(SerialConsole.argument))
        #expect(context.bootArguments.normal.hasSuffix(SerialConsole.argument))

        let hybridUserland = try #require(context.hybridUserland)
        #expect(hybridUserland.hybridProfileID == Self.curatedID)
        #expect(hybridUserland.userlandProfileID == "iphone12,5-d431ap-24B156")
        #expect(hybridUserland.productVersion == "27.2.1")
        #expect(hybridUserland.build == "24B156")
        #expect(hybridUserland.productType == "iPhone12,5")
        #expect(hybridUserland.deviceClass == "d431ap")
        #expect(hybridUserland.sourceRoot == userlandSource.standardizedFileURL.path)
        #expect(hybridUserland.components["OS"] == "043-99001-001.dmg.aea")
        #expect(hybridUserland.components["Cryptex1,SystemOS"] == "043-99002-002.dmg.aea")
        #expect(hybridUserland.components["Cryptex1,AppOS"] == "043-99003-003.dmg")
        #expect(hybridUserland.launchdSHA256 == Self.userlandLaunchdSHA256)
        #expect(hybridUserland.launchdCacheSHA256 == Self.userlandLaunchdCacheSHA256)
        #expect(hybridUserland.launchdCacheDaemonCount == 732)
        #expect(hybridUserland.setupControllerMethodCount == 64)
        #expect(hybridUserland.kernelPlanName == "boot-hybrid-sep")

        let contextURL = bootSource.appendingPathComponent("hybrid-context.json")
        try context.write(to: contextURL)
        let decoded = try JSONDecoder().decode(
            FirmwareWorkflowContext.self,
            from: Data(contentsOf: contextURL)
        )
        #expect(decoded == context)

        // Cryptex entries are optional when OS is present.
        let minimalUserlandSource = try makeFirmwareDirectory(
            productVersion: "27.2.1",
            build: "24B156",
            productTypes: ["iPhone12,5"],
            identities: [
                makeIdentity(
                    variant: "Developer Erase Install (IPSW)",
                    deviceClass: "d431ap",
                    chipID: "0x8030",
                    boardID: "0x02",
                    manifest: ["OS": componentEntry("rootfs-only.dmg.aea")]
                ),
            ]
        )
        defer { try? FileManager.default.removeItem(at: minimalUserlandSource) }

        let minimalContext = try FirmwareWorkflowContext.loadHybrid(
            hybridProfile: hybrid,
            bootSourceRoot: bootSource,
            userlandSourceRoot: minimalUserlandSource,
            serialConsole: false
        )
        #expect(minimalContext.hybridUserland?.components == ["OS": "rootfs-only.dmg.aea"])
    }

    @Test func loadHybridRejectsTraversalMissingOSAndMismatchedUserlandManifests() throws {
        let hybrid = try #require(
            HybridWorkflowRegistry.profiles.first { $0.id == Self.curatedID }
        )
        let bootSource = try makeFirmwareDirectory(
            productVersion: "18.7.12",
            build: "22H390",
            productTypes: ["iPhone11,6"],
            identities: [
                makeIdentity(
                    variant: "Developer Erase Install (IPSW)",
                    deviceClass: "d331pap",
                    chipID: "0x8020",
                    boardID: "0x1A",
                    manifest: bootManifest(osPath: "094-32673-046.dmg.aea")
                ),
            ]
        )
        defer { try? FileManager.default.removeItem(at: bootSource) }

        // Traversal in OS component path.
        let osTraversal = try makeFirmwareDirectory(
            productVersion: "27.2.1",
            build: "24B156",
            productTypes: ["iPhone12,5"],
            identities: [
                makeIdentity(
                    variant: "Developer Erase Install (IPSW)",
                    deviceClass: "d431ap",
                    chipID: "0x8030",
                    boardID: "0x02",
                    manifest: ["OS": componentEntry("../escape.dmg.aea")]
                ),
            ]
        )
        defer { try? FileManager.default.removeItem(at: osTraversal) }
        #expect(throws: PatchfinderError.self) {
            try FirmwareWorkflowContext.loadHybrid(
                hybridProfile: hybrid,
                bootSourceRoot: bootSource,
                userlandSourceRoot: osTraversal,
                serialConsole: false
            )
        }

        // Absolute path in Cryptex1,SystemOS component.
        let cryptexTraversal = try makeFirmwareDirectory(
            productVersion: "27.2.1",
            build: "24B156",
            productTypes: ["iPhone12,5"],
            identities: [
                makeIdentity(
                    variant: "Developer Erase Install (IPSW)",
                    deviceClass: "d431ap",
                    chipID: "0x8030",
                    boardID: "0x02",
                    manifest: [
                        "OS": componentEntry("rootfs.dmg.aea"),
                        "Cryptex1,SystemOS": componentEntry("/tmp/evil-cryptex.dmg.aea"),
                    ]
                ),
            ]
        )
        defer { try? FileManager.default.removeItem(at: cryptexTraversal) }
        #expect(throws: PatchfinderError.self) {
            try FirmwareWorkflowContext.loadHybrid(
                hybridProfile: hybrid,
                bootSourceRoot: bootSource,
                userlandSourceRoot: cryptexTraversal,
                serialConsole: false
            )
        }

        // Missing OS component in userland manifest.
        let missingOS = try makeFirmwareDirectory(
            productVersion: "27.2.1",
            build: "24B156",
            productTypes: ["iPhone12,5"],
            identities: [
                makeIdentity(
                    variant: "Developer Erase Install (IPSW)",
                    deviceClass: "d431ap",
                    chipID: "0x8030",
                    boardID: "0x02",
                    manifest: [
                        "Cryptex1,SystemOS": componentEntry("systemos.dmg.aea"),
                    ]
                ),
            ]
        )
        defer { try? FileManager.default.removeItem(at: missingOS) }
        #expect(throws: PatchfinderError.self) {
            try FirmwareWorkflowContext.loadHybrid(
                hybridProfile: hybrid,
                bootSourceRoot: bootSource,
                userlandSourceRoot: missingOS,
                serialConsole: false
            )
        }

        // Research-only erase identity in userland manifest must be rejected.
        let researchOnly = try makeFirmwareDirectory(
            productVersion: "27.2.1",
            build: "24B156",
            productTypes: ["iPhone12,5"],
            identities: [
                makeIdentity(
                    variant: "Research Developer Erase Install (IPSW)",
                    deviceClass: "d431ap",
                    chipID: "0x8030",
                    boardID: "0x02",
                    manifest: ["OS": componentEntry("rootfs.dmg.aea")]
                ),
            ]
        )
        defer { try? FileManager.default.removeItem(at: researchOnly) }
        #expect(throws: PatchfinderError.self) {
            try FirmwareWorkflowContext.loadHybrid(
                hybridProfile: hybrid,
                bootSourceRoot: bootSource,
                userlandSourceRoot: researchOnly,
                serialConsole: false
            )
        }

        // Wrong build ID on matching hardware class (24B119 vs 24B156) must fail closed.
        let wrongBuild = try makeFirmwareDirectory(
            productVersion: "27.2",
            build: "24B119",
            productTypes: ["iPhone12,5"],
            identities: [
                makeIdentity(
                    variant: "Developer Erase Install (IPSW)",
                    deviceClass: "d431ap",
                    chipID: "0x8030",
                    boardID: "0x02",
                    manifest: ["OS": componentEntry("rootfs.dmg.aea")]
                ),
            ]
        )
        defer { try? FileManager.default.removeItem(at: wrongBuild) }
        #expect(throws: PatchfinderError.self) {
            try FirmwareWorkflowContext.loadHybrid(
                hybridProfile: hybrid,
                bootSourceRoot: bootSource,
                userlandSourceRoot: wrongBuild,
                serialConsole: false
            )
        }
    }

    @Test func standardSingleIPSWContextEncodingRemainsUnchanged() throws {
        let profile = try #require(DeviceWorkflowRegistry.profiles.first)
        let source = try makeFirmwareDirectory(
            productVersion: profile.productVersion,
            build: profile.build,
            productTypes: [profile.productType],
            identities: [
                makeIdentity(
                    variant: "Developer Erase Install (IPSW)",
                    deviceClass: profile.deviceClass,
                    chipID: String(format: "0x%llx", profile.chipID),
                    boardID: String(format: "0x%llx", profile.boardID),
                    manifest: bootManifest(osPath: "rootfs.dmg.aea")
                ),
            ]
        )
        defer { try? FileManager.default.removeItem(at: source) }

        let context = try FirmwareWorkflowContext.load(
            profile: profile,
            sourceRoot: source,
            serialConsole: false
        )
        #expect(context.hybridUserland == nil)

        let url = source.appendingPathComponent("context.json")
        try context.write(to: url)
        let jsonData = try Data(contentsOf: url)
        let document = try #require(
            JSONSerialization.jsonObject(with: jsonData) as? [String: Any]
        )
        #expect(document["schema"] as? Int == 3)
        #expect(document["hybridUserland"] == nil)

        let decoded = try JSONDecoder().decode(FirmwareWorkflowContext.self, from: jsonData)
        #expect(decoded == context)
        #expect(decoded.hybridUserland == nil)

        // Also confirm decoding a legacy JSON payload with no `hybridUserland` key succeeds.
        var stripped = document
        stripped.removeValue(forKey: "hybridUserland")
        let legacyData = try JSONSerialization.data(withJSONObject: stripped)
        let legacyDecoded = try JSONDecoder().decode(FirmwareWorkflowContext.self, from: legacyData)
        #expect(legacyDecoded == context)
        #expect(legacyDecoded.hybridUserland == nil)
    }

    private func multiBoard22H390Identity() throws -> IPSWIdentity {
        try parseIdentity(
            productVersion: "18.7.12",
            build: "22H390",
            productTypes: ["iPhone11,2", "iPhone11,4", "iPhone11,6"],
            identities: [
                ("d331ap", "0x8020", "0x0A"),
                ("d331pap", "0x8020", "0x1A"),
            ]
        )
    }

    private func multiBoard24B156Identity() throws -> IPSWIdentity {
        try parseIdentity(
            productVersion: "27.2.1",
            build: "24B156",
            productTypes: ["iPhone12,3", "iPhone12,5"],
            identities: [
                ("d421ap", "0x8030", "0x06"),
                ("d431ap", "0x8030", "0x02"),
            ]
        )
    }

    private func parseIdentity(
        productVersion: String,
        build: String,
        productTypes: [String],
        identities: [(deviceClass: String, chipID: String, boardID: String)]
    ) throws -> IPSWIdentity {
        let rawIdentities: [[String: Any]] = identities.map { entry in
            [
                "ApBoardID": entry.boardID,
                "ApChipID": entry.chipID,
                "Info": ["DeviceClass": entry.deviceClass],
            ]
        }
        let manifest: [String: Any] = [
            "ProductVersion": productVersion,
            "ProductBuildVersion": build,
            "SupportedProductTypes": productTypes,
            "BuildIdentities": rawIdentities,
        ]
        let data = try PropertyListSerialization.data(
            fromPropertyList: manifest,
            format: .binary,
            options: 0
        )
        return try IPSWManifestInspector.parse(data)
    }

    private func makeFirmwareDirectory(
        productVersion: String,
        build: String,
        productTypes: [String],
        identities: [[String: Any]]
    ) throws -> URL {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("liter8-hybrid-test-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let plist: [String: Any] = [
            "ProductVersion": productVersion,
            "ProductBuildVersion": build,
            "SupportedProductTypes": productTypes,
            "BuildIdentities": identities,
        ]
        let data = try PropertyListSerialization.data(
            fromPropertyList: plist,
            format: .binary,
            options: 0
        )
        try data.write(to: directory.appendingPathComponent("BuildManifest.plist"))
        return directory
    }

    private func makeIdentity(
        variant: String,
        deviceClass: String,
        chipID: String,
        boardID: String,
        manifest: [String: Any]
    ) -> [String: Any] {
        [
            "ApBoardID": boardID,
            "ApChipID": chipID,
            "Info": ["DeviceClass": deviceClass, "Variant": variant],
            "Manifest": manifest,
        ]
    }

    private func bootManifest(osPath: String) -> [String: Any] {
        [
            "iBSS": componentEntry("Firmware/dfu/iBSS.test.im4p"),
            "iBEC": componentEntry("Firmware/dfu/iBEC.test.im4p"),
            "RestoreDeviceTree": componentEntry("Firmware/all_flash/DeviceTree.test.im4p"),
            "RestoreKernelCache": componentEntry("kernelcache.test"),
            "RestoreRamDisk": componentEntry("restore.dmg"),
            "OS": componentEntry(osPath),
        ]
    }

    private func componentEntry(_ path: String) -> [String: Any] {
        ["Info": ["Path": path]]
    }
}
