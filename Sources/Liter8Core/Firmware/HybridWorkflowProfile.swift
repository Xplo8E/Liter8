import Foundation

/// Validation status shared by single-IPSW and hybrid device workflow profiles.
public typealias DeviceWorkflowValidationState = DeviceWorkflowProfile.ValidationState

extension DeviceWorkflowProfile.ValidationState: Codable {}

/// A dual-IPSW pairing combining an A12-compatible bootchain, kernel, and
/// hardware SEPOS base with a newer donor userland.
public struct HybridWorkflowProfile: Codable, Equatable, Sendable {
    public let id: String
    public let bootProfileID: String
    public let userlandProfileID: String
    public let validationState: DeviceWorkflowValidationState
    public let kernelPlanName: String
    public let requiresCryptexPrebootStaging: Bool
    public let requiresDonorGraphicsOverlay: Bool
    public let unverifiedSubsystems: [String]

    public init(
        id: String,
        bootProfileID: String,
        userlandProfileID: String,
        validationState: DeviceWorkflowValidationState = .experimental,
        kernelPlanName: String,
        requiresCryptexPrebootStaging: Bool,
        requiresDonorGraphicsOverlay: Bool,
        unverifiedSubsystems: [String]
    ) {
        self.id = id
        self.bootProfileID = bootProfileID
        self.userlandProfileID = userlandProfileID
        self.validationState = validationState
        self.kernelPlanName = kernelPlanName
        self.requiresCryptexPrebootStaging = requiresCryptexPrebootStaging
        self.requiresDonorGraphicsOverlay = requiresDonorGraphicsOverlay
        self.unverifiedSubsystems = unverifiedSubsystems
    }
}

public enum HybridWorkflowRegistry {
    public static let profiles: [HybridWorkflowProfile] = [
        // Promoted to .reviewed after hardware and reboot-verified runs on
        // iPhone XS Max (iPhone11,6 / d331pap): pairs the iOS 18.7.12 (22H390)
        // A12 T8020 bootchain, kernel, and hardware SEPOS base with the
        // iOS 27.2.1 (24B156) iPhone 11 Pro Max (iPhone12,5 / d431ap, 6.5"
        // 2688x1242 OLED) userland donor. Standalone iphone12,5-d431ap-24B156
        // stays .experimental in DeviceWorkflowRegistry.
        HybridWorkflowProfile(
            id: "iphone11,6-d331pap-22H390+24B156",
            bootProfileID: "iphone11,6-d331pap-22H390",
            userlandProfileID: "iphone12,5-d431ap-24B156",
            validationState: .reviewed,
            kernelPlanName: "boot-hybrid-sep",
            requiresCryptexPrebootStaging: true,
            requiresDonorGraphicsOverlay: true,
            unverifiedSubsystems: [
                "stored-ddi-reboot",
                "blank-state-with-sep-setup",
                "blank-jbroot-clean-install",
                "apns-push-delivery",
                "octagon-circle-join",
                "irisin-v5.1.11",
                "music-offline-drm-airplay",
                "hardware-sep-passcode-apple-pay",
                "cellular-data-volte",
            ]
        ),
    ]

    /// Selects the single curated hybrid profile matching both IPSW identities,
    /// failing closed when either IPSW is multi-board without an explicit board
    /// selection, when either build or pairing is unprofiled, or when an
    /// experimental pairing or boot profile is requested without opt-in.
    /// A `.reviewed` hybrid pairing may match an `.experimental` donor userland
    /// profile without promoting that donor for standalone restores.
    public static func profile(
        bootIdentity: IPSWIdentity,
        userlandIdentity: IPSWIdentity,
        includeExperimental: Bool = false,
        bootBoard: String? = nil,
        userlandBoard: String? = nil
    ) -> HybridWorkflowProfile? {
        // Refuse any multi-board IPSW without explicit board disambiguation,
        // even if only one of its boards happens to have a registered profile.
        if bootBoard == nil && Set(bootIdentity.buildIdentities.map(\.deviceClass)).count != 1 {
            return nil
        }
        if userlandBoard == nil && Set(userlandIdentity.buildIdentities.map(\.deviceClass)).count != 1 {
            return nil
        }

        guard let bootProfile = DeviceWorkflowRegistry.profile(
            for: bootIdentity,
            includeExperimental: includeExperimental,
            board: bootBoard
        ), let userlandProfile = DeviceWorkflowRegistry.profile(
            for: userlandIdentity,
            includeExperimental: true,
            board: userlandBoard
        ) else {
            return nil
        }

        let matches = profiles.filter {
            $0.bootProfileID == bootProfile.id
                && $0.userlandProfileID == userlandProfile.id
                && ($0.validationState == .reviewed || includeExperimental)
        }
        return matches.count == 1 ? matches[0] : nil
    }

    /// Resolves the concrete boot and userland `DeviceWorkflowProfile` entries
    /// referenced by `hybrid`, failing closed if either profile ID is missing
    /// or ambiguous in `DeviceWorkflowRegistry.profiles`.
    public static func resolveProfiles(
        for hybrid: HybridWorkflowProfile
    ) throws -> (boot: DeviceWorkflowProfile, userland: DeviceWorkflowProfile) {
        let bootMatches = DeviceWorkflowRegistry.profiles.filter {
            $0.id == hybrid.bootProfileID
        }
        guard bootMatches.count == 1, let boot = bootMatches.first else {
            throw PatchfinderError.invalidFixture(
                "hybrid profile \(hybrid.id) references unknown boot profile \(hybrid.bootProfileID)"
            )
        }

        let userlandMatches = DeviceWorkflowRegistry.profiles.filter {
            $0.id == hybrid.userlandProfileID
        }
        guard userlandMatches.count == 1, let userland = userlandMatches.first else {
            throw PatchfinderError.invalidFixture(
                "hybrid profile \(hybrid.id) references unknown userland profile \(hybrid.userlandProfileID)"
            )
        }

        guard boot.id != userland.id else {
            throw PatchfinderError.invalidFixture(
                "hybrid profile \(hybrid.id) cannot pair profile \(boot.id) with itself"
            )
        }

        return (boot: boot, userland: userland)
    }
}
