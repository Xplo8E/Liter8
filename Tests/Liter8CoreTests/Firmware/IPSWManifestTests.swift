import Foundation
import Testing
@testable import Liter8Core

struct IPSWManifestTests {
    @Test func parsesIdentityAndSelectsReviewedWorkflow() throws {
        let manifest: [String: Any] = [
            "ProductVersion": "27.0",
            "ProductBuildVersion": "24A5390f",
            "SupportedProductTypes": ["iPhone12,1"],
            "BuildIdentities": [[
                "ApBoardID": "0x04",
                "ApChipID": "0x8030",
                "Info": ["DeviceClass": "n104ap"],
            ]],
        ]
        let data = try PropertyListSerialization.data(
            fromPropertyList: manifest,
            format: .binary,
            options: 0
        )

        let identity = try IPSWManifestInspector.parse(data)
        #expect(identity.productVersion == "27.0")
        #expect(identity.build == "24A5390f")
        #expect(identity.productTypes == ["iPhone12,1"])
        #expect(identity.buildIdentities == [
            .init(deviceClass: "n104ap", chipID: 0x8030, boardID: 0x04),
        ])
        let profile = DeviceWorkflowRegistry.profile(for: identity)
        #expect(profile?.id == "iphone12,1-n104ap-24A5390f")
        #expect(
            profile?.launchdSHA256
                == "9ff28152483244a34cb43cd3541511f6989636e6814611c573b21b2ee43d70f7"
        )
    }

    @Test func releaseSelectsReviewedWorkflow() throws {
        let manifest: [String: Any] = [
            "ProductVersion": "27.0",
            "ProductBuildVersion": "24A435",
            "SupportedProductTypes": ["iPhone12,1"],
            "BuildIdentities": [[
                "ApBoardID": 4,
                "ApChipID": 0x8030,
                "Info": ["DeviceClass": "n104ap"],
            ]],
        ]
        let data = try PropertyListSerialization.data(
            fromPropertyList: manifest,
            format: .xml,
            options: 0
        )

        let identity = try IPSWManifestInspector.parse(data)
        let profile = DeviceWorkflowRegistry.profile(for: identity)
        #expect(profile?.id == "iphone12,1-n104ap-24A435")
        #expect(profile?.validationState == .reviewed)
        #expect(profile?.launchdCacheDaemonCount == 729)
        #expect(profile?.setupControllerMethodCount == 66)
    }

    @Test func d431SelectsExperimentalWorkflow() throws {
        let identity = try identity(
            version: "27.0.1", build: "24A446",
            products: ["iPhone12,3", "iPhone12,5"], boards: [("0x02", "d431ap")]
        )
        #expect(identity.buildIdentities == [
            .init(deviceClass: "d431ap", chipID: 0x8030, boardID: 0x02),
        ])
        let profile = DeviceWorkflowRegistry.profile(for: identity, includeExperimental: true)
        #expect(profile?.id == "iphone12,5-d431ap-24A446")
        #expect(profile?.validationState == .experimental)
    }

    /// 24A437 ships one IPSW for both Pro boards, so the board ID is the only
    /// thing separating them. Picking the wrong entry would hand a phone the
    /// other board's boot plan, which is why this asserts the id and not just
    /// that something matched.
    @Test(arguments: [
        ("0x06", "d421ap", "iPhone12,3", "iphone12,3-d421ap-24A437"),
        ("0x02", "d431ap", "iPhone12,5", "iphone12,5-d431ap-24A437"),
    ])
    func proBoardsSelectTheirOwnExperimentalWorkflow(
        board: String, deviceClass: String, productType: String, expectedID: String
    ) throws {
        let identity = try identity(
            version: "27.0", build: "24A437",
            products: ["iPhone12,3", "iPhone12,5"], boards: [(board, deviceClass)]
        )

        // Nothing on this build is device-validated, so the default lookup has
        // to refuse before the opt-in lookup is allowed to succeed.
        #expect(DeviceWorkflowRegistry.profile(for: identity) == nil)

        let profile = DeviceWorkflowRegistry.profile(for: identity, includeExperimental: true)
        #expect(profile?.id == expectedID)
        #expect(profile?.productType == productType)
        #expect(profile?.validationState == .experimental)
    }

    /// A dual-device IPSW lists both boards, so both profiles match it and the
    /// archive cannot say which phone is attached. Returning either one would
    /// hand a device the other board's boot plan and iBSS. Both builds must be
    /// ambiguous until a board is named and refused without `--experimental`.
    ///
    /// The 24B119 identity is the real one from
    /// `iPhone12,3,iPhone12,5_27.2_24B119_Restore.ipsw`.
    @Test(arguments: [("27.0", "24A437"), ("27.2", "24B119")])
    func aDualBoardIPSWIsAmbiguousUntilABoardIsNamed(version: String, build: String) throws {
        let identity = try identity(
            version: version, build: build, products: ["iPhone12,3", "iPhone12,5"],
            boards: [("0x06", "d421ap"), ("0x02", "d431ap")]
        )

        // Neither board has a device run, so the default lookup must refuse
        // even though a reviewed n104 entry exists for 24B119.
        #expect(DeviceWorkflowRegistry.matchingProfiles(for: identity).isEmpty)

        let both = DeviceWorkflowRegistry.matchingProfiles(
            for: identity,
            includeExperimental: true
        )
        #expect(both.count == 2)
        #expect(DeviceWorkflowRegistry.profile(for: identity, includeExperimental: true) == nil)

        let message = DeviceWorkflowRegistry.ambiguityMessage(both)
        #expect(message.contains("d421ap"))
        #expect(message.contains("d431ap"))
        #expect(message.contains("--board"))

        for (board, expected) in [
            ("d421ap", "iphone12,3-d421ap-\(build)"),
            ("d431ap", "iphone12,5-d431ap-\(build)"),
        ] {
            let picked = DeviceWorkflowRegistry.profile(
                for: identity, includeExperimental: true, board: board
            )
            #expect(picked?.id == expected)
            #expect(picked?.validationState == .experimental)
        }

        // The reviewed 24B119 iPhone 11 entry shares the build and the chip ID
        // and differs only in board ID, so it must not match this IPSW at all.
        #expect(!both.contains { $0.deviceClass == "n104ap" })
        #expect(DeviceWorkflowRegistry.matchingProfiles(
            for: identity, includeExperimental: true, board: "n104ap"
        ).isEmpty)
    }

    /// The common case must not regress: one board in the manifest resolves
    /// with no `--board` at all.
    @Test func aSingleBoardIPSWNeedsNoBoardArgument() throws {
        let identity = try identity(
            version: "27.0.1", build: "24A446",
            products: ["iPhone12,1"], boards: [("0x04", "n104ap")]
        )
        let profile = DeviceWorkflowRegistry.profile(for: identity)
        #expect(profile?.id == "iphone12,1-n104ap-24A446")
        #expect(profile?.validationState == .reviewed)
    }

    @Test func twentyFourC101SelectsReviewedIPhone11ButNotProBoards() throws {
        let iphone11 = try identity(
            version: "27.3.1", build: "24C101",
            products: ["iPhone12,1"], boards: [("0x04", "n104ap")]
        )
        let profile = DeviceWorkflowRegistry.profile(for: iphone11)
        #expect(profile?.id == "iphone12,1-n104ap-24C101")
        #expect(profile?.validationState == .reviewed)
        #expect(profile?.bootPlan.supportsTFP0KernelTaskPort == false)

        let proIPSW = try identity(
            version: "27.3.1", build: "24C101",
            products: ["iPhone12,3", "iPhone12,5"],
            boards: [("0x06", "d421ap"), ("0x02", "d431ap")]
        )
        #expect(DeviceWorkflowRegistry.matchingProfiles(for: proIPSW).isEmpty)
        let proProfiles = DeviceWorkflowRegistry.matchingProfiles(
            for: proIPSW, includeExperimental: true
        )
        #expect(Set(proProfiles.map(\.id)) == [
            "iphone12,3-d421ap-24C101", "iphone12,5-d431ap-24C101",
        ])
        #expect(proProfiles.allSatisfy { $0.validationState == .experimental })
    }

    /// The identity parsed from a synthetic binary-plist BuildManifest for T8030
    /// boards, with the hex-string IDs Apple ships.
    private func identity(
        version: String, build: String, products: [String],
        boards: [(boardID: String, deviceClass: String)]
    ) throws -> IPSWIdentity {
        let manifest: [String: Any] = [
            "ProductVersion": version,
            "ProductBuildVersion": build,
            "SupportedProductTypes": products,
            "BuildIdentities": boards.map { board -> [String: Any] in
                ["ApBoardID": board.boardID, "ApChipID": "0x8030",
                 "Info": ["DeviceClass": board.deviceClass]]
            },
        ]
        let data = try PropertyListSerialization.data(
            fromPropertyList: manifest, format: .binary, options: 0
        )
        return try IPSWManifestInspector.parse(data)
    }

    /// Both Pro boards read their guards from the one root filesystem the
    /// 24A437 IPSW ships, so a change to either entry alone is a mistake.
    @Test(arguments: ["24A437", "24A446", "24B119"])
    func proBoardsShareTheirMeasuredGuards(build: String) {
        let pro = DeviceWorkflowRegistry.profiles.filter {
            $0.build == build && $0.deviceClass.hasPrefix("d4")
        }
        #expect(pro.count == 2)
        #expect(Set(pro.map(\.launchdSHA256)).count == 1)
        #expect(Set(pro.map(\.launchdCacheSHA256)).count == 1)
        #expect(Set(pro.map(\.launchdCacheDaemonCount)).count == 1)
        #expect(Set(pro.map(\.setupControllerMethodCount)).count == 1)
        #expect(Set(pro.map(\.extractedDirectoryName)).count == 1)
        #expect(Set(pro.map(\.boardID)) == [0x06, 0x02])
    }

    /// The SE 2nd generation ships its own single-board IPSW, so once
    /// experiments are allowed in the profile resolves with no board
    /// argument at all, and the default lookup keeps refusing it. The cache
    /// digest was measured on this board's rootfs copy and must not silently
    /// follow the reviewed iPhone 11 entry that shares this build.
    @Test func d79apOn24B156IsExperimentalSingleBoard() throws {
        let identity = try identity(
            version: "27.2.1", build: "24B156",
            products: ["iPhone12,8"], boards: [("0x10", "d79ap")]
        )

        #expect(DeviceWorkflowRegistry.matchingProfiles(for: identity).isEmpty)

        let profile = DeviceWorkflowRegistry.profile(
            for: identity, includeExperimental: true
        )
        #expect(profile?.id == "iphone12,8-d79ap-24B156")
        #expect(profile?.validationState == .experimental)
        #expect(profile?.boardID == 0x10)
        #expect(profile?.deviceClass == "d79ap")
        #expect(
            profile?.launchdCacheSHA256
                != "a07c37e3ffa51167cc43c1212008a25cb650c964bafaf281a298e5c01d9f597d"
        )
        #expect(profile?.enableAssistiveTouch == true)
        #expect(profile?.bootPlan.supportsTFP0KernelTaskPort == false)
    }
}

struct D331BootPlanTests {
    /// Measured on hardware (2026-12-16): d331 iBoot refused a re-encoded
    /// uncompressed iBEC while the still-compressed patched iBSS booted. Both
    /// d331 boards share that iBoot, so both must keep the shipped LZFSE. This
    /// is asserted explicitly because the type's default is `false`, and the
    /// default is what produced the refused iBEC.
    @Test(arguments: [
        ("d331pap", UInt64(0x1A), "iphone11,6-d331pap-22H390"),
        ("d331ap", UInt64(0x0A), "iphone11,4-d331ap-22H390"),
    ])
    func d331ProfilesPreserveIM4PCompression(deviceClass: String, boardID: UInt64, profileID: String) throws {
        let manifest: [String: Any] = [
            "ProductVersion": "18.7.12",
            "ProductBuildVersion": "22H390",
            "SupportedProductTypes": ["iPhone11,4", "iPhone11,6"],
            "BuildIdentities": [[
                "ApBoardID": String(boardID),
                "ApChipID": "0x8020",
                "Info": ["DeviceClass": deviceClass],
            ]],
        ]
        let data = try PropertyListSerialization.data(fromPropertyList: manifest, format: .binary, options: 0)
        let identity = try IPSWManifestInspector.parse(data)

        let profile = try #require(DeviceWorkflowRegistry.profile(for: identity, includeExperimental: true))
        #expect(profile.id == profileID)
        #expect(profile.bootPlan.preservesIM4PCompression)
    }

    /// The supported device must not inherit the change: n104 boots
    /// uncompressed images, and its reviewed profiles keep the default.
    @Test func n104ProfilesStillBootUncompressed() {
        for profile in DeviceWorkflowRegistry.profiles where profile.deviceClass == "n104ap" {
            #expect(!profile.bootPlan.preservesIM4PCompression, "\(profile.id) must not preserve compression")
        }
    }
}
