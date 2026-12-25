import Foundation

/// Boot-argument literals the host sends with `setenv boot-args` before
/// `bootx`.
///
/// These literals are patch semantics: the resolvers write the same strings
/// into iBSS as its `snprintf` format, so a copy held by the Python workflow
/// could drift from the image. `restore` is the SSHRD/restore-mode literal and
/// `normal` is the normal-boot literal.
public struct FirmwareBootArguments: Codable, Equatable, Sendable {
    public let restore: String
    public let normal: String

    public init(restore: String, normal: String) {
        self.restore = restore
        self.normal = normal
    }
}

/// The exact identity a TSS request has to be signed for.
///
/// Taken from the selected device workflow profile, which is what
/// `DeviceWorkflowRegistry` matched against the BuildManifest, rather than from
/// anything the caller typed.
public struct FirmwareTSSIdentity: Codable, Equatable, Sendable {
    public let productType: String
    public let deviceClass: String
    public let boardID: UInt64
    public let chipID: UInt64
    public let build: String
    public let productVersion: String

    public init(
        productType: String,
        deviceClass: String,
        boardID: UInt64,
        chipID: UInt64,
        build: String,
        productVersion: String
    ) {
        self.productType = productType
        self.deviceClass = deviceClass
        self.boardID = boardID
        self.chipID = chipID
        self.build = build
        self.productVersion = productVersion
    }
}

/// BuildManifest-derived donor userland identity and rootfs guards exported for
/// hybrid workflows where the root filesystem and Cryptexes come from a newer
/// IPSW than the bootchain and kernel.
public struct HybridUserlandContext: Codable, Equatable, Sendable {
    public let hybridProfileID: String
    public let userlandProfileID: String
    public let productVersion: String
    public let build: String
    public let productType: String
    public let deviceClass: String
    public let sourceRoot: String
    public let components: [String: String]
    public let launchdSHA256: String
    public let launchdCacheSHA256: String
    public let launchdCacheDaemonCount: Int
    public let setupControllerMethodCount: Int
    public let kernelPlanName: String

    public init(
        hybridProfileID: String,
        userlandProfileID: String,
        productVersion: String,
        build: String,
        productType: String,
        deviceClass: String,
        sourceRoot: String,
        components: [String: String],
        launchdSHA256: String,
        launchdCacheSHA256: String,
        launchdCacheDaemonCount: Int,
        setupControllerMethodCount: Int,
        kernelPlanName: String
    ) {
        self.hybridProfileID = hybridProfileID
        self.userlandProfileID = userlandProfileID
        self.productVersion = productVersion
        self.build = build
        self.productType = productType
        self.deviceClass = deviceClass
        self.sourceRoot = sourceRoot
        self.components = components
        self.launchdSHA256 = launchdSHA256
        self.launchdCacheSHA256 = launchdCacheSHA256
        self.launchdCacheDaemonCount = launchdCacheDaemonCount
        self.setupControllerMethodCount = setupControllerMethodCount
        self.kernelPlanName = kernelPlanName
    }
}

/// BuildManifest-derived input shared with the generic Python workflow.
///
/// Python receives semantic component names such as `iBSS` and
/// `RestoreKernelCache`; it never guesses board-specific filenames. Binary
/// signatures and replacement instructions remain exclusively in Swift.
public struct FirmwareWorkflowContext: Codable, Equatable, Sendable {
    public static let schemaVersion = 3

    public let schema: Int
    public let profileID: String
    public let productVersion: String
    public let build: String
    public let productType: String
    public let deviceClass: String
    public let variant: String
    public let sourceRoot: String
    public let components: [String: String]
    /// Reviewed board-specific additions to the generic boot recipes.
    public let bootPlan: DeviceBootPlan
    /// Boot-argument literals Python must send with `setenv boot-args`
    /// immediately before `bootx`.
    public let bootArguments: FirmwareBootArguments
    /// The exact TSS identity a ticket has to be minted for. Python builds the
    /// request from these; it never derives them from the IPSW filename.
    public let tss: FirmwareTSSIdentity
    /// Optional donor userland identity and rootfs guards for hybrid workflows.
    /// Kept `nil` (and omitted from JSON) for standard single-IPSW workflows.
    public let hybridUserland: HybridUserlandContext?

    public init(
        schema: Int = FirmwareWorkflowContext.schemaVersion,
        profileID: String,
        productVersion: String,
        build: String,
        productType: String,
        deviceClass: String,
        variant: String,
        sourceRoot: String,
        components: [String: String],
        bootPlan: DeviceBootPlan,
        bootArguments: FirmwareBootArguments,
        tss: FirmwareTSSIdentity,
        hybridUserland: HybridUserlandContext? = nil
    ) {
        self.schema = schema
        self.profileID = profileID
        self.productVersion = productVersion
        self.build = build
        self.productType = productType
        self.deviceClass = deviceClass
        self.variant = variant
        self.sourceRoot = sourceRoot
        self.components = components
        self.bootPlan = bootPlan
        self.bootArguments = bootArguments
        self.tss = tss
        self.hybridUserland = hybridUserland
    }

    /// Select the normal developer erase identity for the profile's hardware.
    /// Research and upgrade identities often point at different iBoot or
    /// ramdisk artifacts, so silently taking the first manifest entry is unsafe.
    ///
    /// `serialConsole` is passed in rather than read from the environment:
    /// `--serial` reaches the resolvers as a child-process variable, and the
    /// context is written by the parent before that child exists.
    public static func load(
        profile: DeviceWorkflowProfile,
        sourceRoot: URL,
        serialConsole: Bool
    ) throws -> FirmwareWorkflowContext {
        let selection = try loadEraseIdentityComponents(
            profile: profile,
            sourceRoot: sourceRoot,
            requiredComponents: [
                "iBSS", "iBEC", "RestoreDeviceTree", "RestoreKernelCache", "RestoreRamDisk",
            ]
        )

        return FirmwareWorkflowContext(
            schema: schemaVersion,
            profileID: profile.id,
            productVersion: profile.productVersion,
            build: profile.build,
            productType: profile.productType,
            deviceClass: profile.deviceClass,
            variant: selection.variant,
            sourceRoot: sourceRoot.standardizedFileURL.path,
            components: selection.components,
            bootPlan: profile.bootPlan,
            bootArguments: FirmwareBootArguments(
                restore: IBSSRamdiskResolver.bootArguments(serial: serialConsole),
                normal: IBSSBootArgsResolver.normalBootArguments(serial: serialConsole)
            ),
            tss: FirmwareTSSIdentity(
                productType: profile.productType,
                deviceClass: profile.deviceClass,
                boardID: profile.boardID,
                chipID: profile.chipID,
                build: profile.build,
                productVersion: profile.productVersion
            )
        )
    }

    /// Load a dual-IPSW hybrid workflow context pairing a bootchain/kernel/SEPOS
    /// base context from `bootSourceRoot` with validated donor userland rootfs
    /// and Cryptex components from `userlandSourceRoot`.
    public static func loadHybrid(
        hybridProfile: HybridWorkflowProfile,
        bootSourceRoot: URL,
        userlandSourceRoot: URL,
        serialConsole: Bool
    ) throws -> FirmwareWorkflowContext {
        let (bootProfile, userlandProfile) = try HybridWorkflowRegistry.resolveProfiles(
            for: hybridProfile
        )
        guard let launchdSHA256 = userlandProfile.launchdSHA256, !launchdSHA256.isEmpty else {
            throw PatchfinderError.invalidFixture(
                "hybrid userland profile \(userlandProfile.id) has no launchdSHA256 guard"
            )
        }

        let bootContext = try load(
            profile: bootProfile,
            sourceRoot: bootSourceRoot,
            serialConsole: serialConsole
        )
        let userlandSelection = try loadEraseIdentityComponents(
            profile: userlandProfile,
            sourceRoot: userlandSourceRoot,
            requiredComponents: ["OS"]
        )

        let hybridUserland = HybridUserlandContext(
            hybridProfileID: hybridProfile.id,
            userlandProfileID: userlandProfile.id,
            productVersion: userlandProfile.productVersion,
            build: userlandProfile.build,
            productType: userlandProfile.productType,
            deviceClass: userlandProfile.deviceClass,
            sourceRoot: userlandSourceRoot.standardizedFileURL.path,
            components: userlandSelection.components,
            launchdSHA256: launchdSHA256,
            launchdCacheSHA256: userlandProfile.launchdCacheSHA256,
            launchdCacheDaemonCount: userlandProfile.launchdCacheDaemonCount,
            setupControllerMethodCount: userlandProfile.setupControllerMethodCount,
            kernelPlanName: hybridProfile.kernelPlanName
        )

        return FirmwareWorkflowContext(
            schema: bootContext.schema,
            profileID: bootContext.profileID,
            productVersion: bootContext.productVersion,
            build: bootContext.build,
            productType: bootContext.productType,
            deviceClass: bootContext.deviceClass,
            variant: bootContext.variant,
            sourceRoot: bootContext.sourceRoot,
            components: bootContext.components,
            bootPlan: bootContext.bootPlan,
            bootArguments: bootContext.bootArguments,
            tss: bootContext.tss,
            hybridUserland: hybridUserland
        )
    }

    /// Write atomically so an interrupted command cannot leave Python with a
    /// truncated or half-updated component map.
    public func write(to url: URL) throws {
        let data = try JSONEncoder.liter8.encode(self)
        try data.write(to: url, options: .atomic)
    }

    private static func loadEraseIdentityComponents(
        profile: DeviceWorkflowProfile,
        sourceRoot: URL,
        requiredComponents: [String]
    ) throws -> (variant: String, components: [String: String]) {
        let manifestURL = sourceRoot.appendingPathComponent("BuildManifest.plist")
        let object = try PropertyListSerialization.propertyList(
            from: Data(contentsOf: manifestURL),
            format: nil
        )
        guard let plist = object as? [String: Any],
              let identities = plist["BuildIdentities"] as? [[String: Any]] else {
            throw PatchfinderError.invalidFixture(
                "BuildManifest.plist contains no build identities"
            )
        }

        try validateManifestMetadataIfPresent(plist: plist, profile: profile)

        let hardwareMatches = identities.filter { identity in
            guard let info = identity["Info"] as? [String: Any] else { return false }
            return info["DeviceClass"] as? String == profile.deviceClass
                && integer(identity["ApChipID"]) == profile.chipID
                && integer(identity["ApBoardID"]) == profile.boardID
        }
        let eraseMatches = hardwareMatches.filter { identity in
            guard let info = identity["Info"] as? [String: Any],
                  let variant = info["Variant"] as? String else { return false }
            let normalized = variant.lowercased()
            return normalized.contains("erase install") && !normalized.contains("research")
        }
        guard eraseMatches.count == 1, let selected = eraseMatches.first,
              let info = selected["Info"] as? [String: Any],
              let variant = info["Variant"] as? String,
              let manifest = selected["Manifest"] as? [String: Any] else {
            throw PatchfinderError.invalidFixture(
                "expected exactly one non-research erase identity for \(profile.deviceClass); found \(eraseMatches.count)"
            )
        }

        var components: [String: String] = [:]
        for (name, rawEntry) in manifest {
            guard let entry = rawEntry as? [String: Any],
                  let componentInfo = entry["Info"] as? [String: Any],
                  let path = componentInfo["Path"] as? String else { continue }
            try validateRelativeComponentPath(path, name: name)
            components[name] = path
        }

        let missing = requiredComponents.filter { components[$0] == nil }
        guard missing.isEmpty else {
            throw PatchfinderError.invalidFixture(
                "selected BuildManifest identity is missing components: \(missing.joined(separator: ", "))"
            )
        }

        return (variant: variant, components: components)
    }

    private static func validateManifestMetadataIfPresent(
        plist: [String: Any],
        profile: DeviceWorkflowProfile
    ) throws {
        if let rawVersion = plist["ProductVersion"] {
            guard let version = rawVersion as? String, version == profile.productVersion else {
                throw PatchfinderError.invalidFixture(
                    "BuildManifest ProductVersion does not match profile \(profile.id) (\(profile.productVersion))"
                )
            }
        }
        if let rawBuild = plist["ProductBuildVersion"] {
            guard let build = rawBuild as? String, build == profile.build else {
                throw PatchfinderError.invalidFixture(
                    "BuildManifest ProductBuildVersion does not match profile \(profile.id) (\(profile.build))"
                )
            }
        }
        if let rawProductTypes = plist["SupportedProductTypes"] {
            guard let productTypes = rawProductTypes as? [String],
                  productTypes.contains(profile.productType) else {
                throw PatchfinderError.invalidFixture(
                    "BuildManifest SupportedProductTypes does not include \(profile.productType) for profile \(profile.id)"
                )
            }
        }
    }

    private static func validateRelativeComponentPath(_ path: String, name: String) throws {
        let parts = path.split(separator: "/", omittingEmptySubsequences: false)
        guard !path.isEmpty,
              !path.hasPrefix("/"),
              !path.contains("\\"),
              !path.contains("\0"),
              parts.allSatisfy({ !$0.isEmpty && $0 != "." && $0 != ".." }) else {
            throw PatchfinderError.invalidFixture(
                "BuildManifest component \(name) has unsafe path: \(path)"
            )
        }
    }

    private static func integer(_ value: Any?) -> UInt64? {
        if let number = value as? NSNumber { return number.uint64Value }
        guard let text = value as? String else { return nil }
        if text.hasPrefix("0x") || text.hasPrefix("0X") {
            return UInt64(text.dropFirst(2), radix: 16)
        }
        return UInt64(text, radix: 10)
    }
}

private extension JSONEncoder {
    static var liter8: JSONEncoder {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        return encoder
    }
}
