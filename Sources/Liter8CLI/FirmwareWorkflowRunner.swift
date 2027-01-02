import Darwin
import Foundation
import Liter8Core

/// Owns the `fw prepare` host workflow.
///
/// Swift inspects the IPSW, chooses a reviewed profile, and streams the archive
/// into a staging directory. Python is used only by later build orchestration.
enum FirmwareWorkflowRunner {
    static var actionNames: [String] {
        (["prepare"] + FirmwareScriptRunner.actionNames).sorted()
    }

    static func run(
        file: URL,
        workDirectory: URL,
        includeExperimental: Bool,
        board: String?
    ) throws {
        let identity = try IPSWManifestInspector.inspect(ipsw: file)
        // Refuse an ambiguous IPSW even here, where extraction itself is safe.
        // The directory it would create is named after whichever profile won,
        // and a later device stage reading that name has no way to know the
        // choice was arbitrary.
        let anyBoard = DeviceWorkflowRegistry.matchingProfiles(
            for: identity,
            includeExperimental: true
        )
        let forThisBoard = board.map { named in
            anyBoard.filter { $0.deviceClass == named }
        } ?? anyBoard
        if forThisBoard.count > 1 {
            throw PatchfinderError.invalidFixture(
                DeviceWorkflowRegistry.ambiguityMessage(forThisBoard)
            )
        }
        // A --board that matched nothing on an IPSW Liter8 does know is a typo.
        // Extracting anyway would look like success.
        if let board, forThisBoard.isEmpty, !anyBoard.isEmpty {
            throw PatchfinderError.invalidFixture(
                DeviceWorkflowRegistry.unknownBoardMessage(board, offered: anyBoard)
            )
        }
        let profile = DeviceWorkflowRegistry.profile(
            for: identity,
            includeExperimental: includeExperimental,
            board: board
        )

        // Extraction is a local unzip: it never contacts a device, so having a
        // reviewed workflow profile is not a precondition for it. Requiring one
        // here blocked research on any new build, which is the moment the tool
        // is most useful, and forced the components to be unzipped by hand
        // instead.
        //
        // Device safety is unaffected. Every action that can reach hardware
        // goes through runPreparedAction, which performs its own independent
        // profile lookup against the extracted BuildManifest and refuses when
        // there is no match. Ungating this path cannot make an unvalidated
        // build restorable.
        //
        // One refusal is kept: a profile that exists but is being withheld for
        // review is a decision the caller can opt into, and silently extracting
        // would hide that from them.
        if profile == nil,
           let candidate = DeviceWorkflowRegistry.profile(
               for: identity,
               includeExperimental: true,
               board: board
           ), candidate.validationState == .experimental {
            throw PatchfinderError.invalidFixture(
                "firmware profile \(candidate.id) is experimental; rerun with --experimental"
            )
        }

        // Profiles name their output directory after the IPSW, so an unprofiled
        // build follows the same convention rather than inventing a second one.
        let extractedName = profile?.extractedDirectoryName
            ?? file.deletingPathExtension().lastPathComponent

        var isDirectory: ObjCBool = false
        guard FileManager.default.fileExists(
            atPath: workDirectory.path,
            isDirectory: &isDirectory
        ), isDirectory.boolValue else {
            throw PatchfinderError.invalidFixture(
                "firmware work directory does not exist: \(workDirectory.path)"
            )
        }

        if let profile {
            print("firmware profile: \(profile.id)")
            if profile.validationState == .experimental {
                print("  validation: EXPERIMENTAL, not promoted to reviewed")
            }
            print("  device/board: \(profile.productType) / \(profile.deviceClass)")
        } else {
            let devices = identity.productTypes.joined(separator: ", ")
            let boards = Set(identity.buildIdentities.map(\.deviceClass)).sorted()
                .joined(separator: ", ")
            print("firmware profile: none for this build")
            print("  EXTRACTION ONLY. No reviewed workflow profile exists, so every device action (make-cfw, restore-cfw, boot, provision) will refuse.")
            print("  device/board: \(devices) / \(boards)")
        }
        print("  iOS/build: \(identity.productVersion) (\(identity.build))")
        print("  IPSW: \(file.path)")
        print("  work directory: \(workDirectory.path)")
        fflush(stdout)

        let fileManager = FileManager.default
        let extracted = workDirectory.appendingPathComponent(extractedName)
        let marker = extracted.appendingPathComponent(".extract-complete")

        if fileManager.fileExists(atPath: marker.path) {
            try verify(profile: profile, expecting: identity, in: extracted)
            try IPSWUnzip.verifyExtractedTree(file, at: extracted)
            print("already extracted and verified: \(extracted.path)")
            return
        }
        guard !fileManager.fileExists(atPath: extracted.path) else {
            throw PatchfinderError.invalidFixture(
                "incomplete firmware directory already exists: \(extracted.path); move or remove it before retrying"
            )
        }

        if let staleStaging = try fileManager.contentsOfDirectory(atPath: workDirectory.path)
            .first(where: { $0.hasPrefix(".liter8-extract-") }) {
            throw PatchfinderError.invalidFixture(
                "stale Liter8 extraction found at \(workDirectory.appendingPathComponent(staleStaging).path); move or remove it before retrying"
            )
        }

        // A deterministic name prevents repeated interrupted runs from filling
        // the volume with abandoned UUID directories. The final rename remains
        // atomic because staging and output live on the same filesystem.
        let staging = workDirectory
            .appendingPathComponent(".liter8-extract-\(profile?.id ?? extractedName)")
        try fileManager.createDirectory(at: staging, withIntermediateDirectories: false)
        defer { try? fileManager.removeItem(at: staging) }

        print("extracting with \(try IPSWUnzip.sevenZipExecutable().path) ...")
        fflush(stdout)
        try IPSWUnzip.extract(file, to: staging)
        try verify(profile: profile, expecting: identity, in: staging)
        try Data().write(to: staging.appendingPathComponent(".extract-complete"))
        try fileManager.moveItem(at: staging, to: extracted)
        print("verified extracted firmware: \(extracted.path)")
    }

    /// Confirm an extracted tree is the firmware it claims to be.
    ///
    /// With a profile the check is that the profile still supports what landed.
    /// Without one there is nothing to match against, so it falls back to the
    /// weaker but still meaningful question: is this the archive the caller
    /// pointed at? That is what catches a stale or swapped directory being
    /// silently reused, which is the failure the marker file would otherwise
    /// hide.
    private static func verify(
        profile: DeviceWorkflowProfile?,
        expecting source: IPSWIdentity,
        in directory: URL
    ) throws {
        let manifest = directory.appendingPathComponent("BuildManifest.plist")
        let identity = try IPSWManifestInspector.parse(Data(contentsOf: manifest))

        guard let profile else {
            guard identity.build == source.build,
                  identity.productVersion == source.productVersion
            else {
                throw PatchfinderError.fixtureMismatch(
                    "extracted BuildManifest is iOS \(identity.productVersion) (\(identity.build)), "
                        + "but the IPSW is iOS \(source.productVersion) (\(source.build))"
                )
            }
            return
        }

        guard profile.supports(identity) else {
            throw PatchfinderError.fixtureMismatch(
                "extracted BuildManifest does not match the selected firmware profile"
            )
        }
    }

    /// Run a post-extraction action against the same working directory used by
    /// `fw prepare`. Every invocation revalidates the extracted manifest, so a
    /// copied or stale directory cannot silently select the wrong scripts.
    static func runPreparedAction(
        _ action: String,
        workDirectory: URL,
        python: String?,
        resourceDirectory: URL?,
        ticket: URL?,
        sshrdPayload: URL?,
        includeExperimental: Bool,
        board: String?,
        withSEP: Bool = false,
        jbMode: JailbreakMode = .rootless,
        pkgManager: PackageManager? = nil,
        workflowEnvironment: [String: String] = [:]
    ) throws {
        // Scan the work directory once, then narrow. Keeping the unnarrowed
        // list lets the failure path name the boards this IPSW does offer
        // without reading every BuildManifest a second time.
        let onDisk = try DeviceWorkflowRegistry.profiles.compactMap { profile -> DeviceWorkflowProfile? in
            let manifest = workDirectory
                .appendingPathComponent(profile.extractedDirectoryName)
                .appendingPathComponent("BuildManifest.plist")
            guard FileManager.default.fileExists(atPath: manifest.path) else { return nil }
            let identity = try IPSWManifestInspector.parse(Data(contentsOf: manifest))
            return profile.supports(identity) ? profile : nil
        }
        let allMatches = board == nil ? onDisk : onDisk.filter { $0.deviceClass == board }
        // Refuse multi-board ambiguity before checking `.experimental` (matching
        // `fw prepare`), so a shared IPSW mixing `.reviewed` (e.g. d331pap) and
        // `.experimental` (e.g. d331ap) directs the operator to pass `--board`
        // rather than silently selecting a board or asking for `--experimental`.
        if allMatches.count > 1 {
            throw PatchfinderError.invalidFixture(
                DeviceWorkflowRegistry.ambiguityMessage(allMatches)
            )
        }
        if !includeExperimental,
           let candidate = allMatches.first(where: { $0.validationState == .experimental }) {
            throw PatchfinderError.invalidFixture(
                "firmware profile \(candidate.id) is experimental; rerun with --experimental"
            )
        }
        let matches = allMatches.filter {
            $0.validationState == .reviewed || includeExperimental
        }

        // Several matches is not a work-directory problem, so it does not get
        // work-directory advice. One IPSW that supports two boards matches two
        // profiles, and only the operator knows which phone is attached.
        guard matches.count == 1, let profile = matches.first else {
            guard matches.isEmpty else {
                throw PatchfinderError.invalidFixture(
                    DeviceWorkflowRegistry.ambiguityMessage(matches)
                )
            }
            // A --board nobody matched is a typo far more often than a missing
            // profile, so say which boards were on offer instead of sending
            // the operator to go write one.
            if let board, !onDisk.isEmpty {
                throw PatchfinderError.invalidFixture(
                    DeviceWorkflowRegistry.unknownBoardMessage(board, offered: onDisk)
                )
            }
            throw PatchfinderError.invalidFixture(
                """
                no supported extracted IPSW was found in \(workDirectory.path); \
                prepare a supported IPSW or add an exact device workflow profile
                """
            )
        }

        print("firmware profile: \(profile.id)")
        if profile.validationState == .experimental {
            print("  validation: EXPERIMENTAL, not promoted to reviewed")
        }
        print("  iOS/build: \(profile.productVersion) (\(profile.build))")
        print("  device/board: \(profile.productType) / \(profile.deviceClass)")
        fflush(stdout)
        if workflowEnvironment["LITER8_TFP0"] == "1",
           !profile.bootPlan.supportsTFP0KernelTaskPort {
            throw PatchfinderError.invalidFixture(
                "tfp0 is not supported for firmware profile \(profile.id)"
            )
        }
        if workflowEnvironment["LITER8_HYBRID_IOS27"] == "1" {
            guard action == "get-boot" || action == "hybrid-provision" else {
                throw PatchfinderError.invalidFixture(
                    "--hybrid-ios27 is only valid for fw get-boot or fw hybrid-provision"
                )
            }
            guard let hybridProfile = HybridWorkflowRegistry.profiles.first(where: {
                $0.bootProfileID == profile.id
            }) else {
                throw PatchfinderError.invalidFixture(
                    "--hybrid-ios27 is not supported for firmware profile \(profile.id)"
                )
            }
            guard hybridProfile.validationState == .reviewed || includeExperimental else {
                throw PatchfinderError.invalidFixture(
                    "--hybrid-ios27 requires --experimental for unreviewed hybrid profile \(hybridProfile.id)"
                )
            }
            if action == "get-boot" {
                guard withSEP else {
                    throw PatchfinderError.invalidFixture(
                        "--hybrid-ios27 requires --with-sep"
                    )
                }
                guard workflowEnvironment["LITER8_TFP0"] != "1" else {
                    throw PatchfinderError.invalidFixture(
                        "--hybrid-ios27 cannot be combined with --tfp0"
                    )
                }
            }
            _ = try HybridWorkflowRegistry.resolveProfiles(for: hybridProfile)
        }
        let sourceRoot = workDirectory.appendingPathComponent(profile.extractedDirectoryName)
        let serialConsole = workflowEnvironment[SerialConsole.environmentKey] == "1"
        let hybridPair = try matchingHybridProfiles(
            forBootProfile: profile,
            includeExperimental: includeExperimental
        )
        // `--serial` is carried as a child-process variable, so the literal in
        // the context has to be built from the flag the caller passed rather
        // than from this process's environment.
        let context = try buildWorkflowContext(
            profile: profile,
            sourceRoot: sourceRoot,
            workDirectory: workDirectory,
            hybridPair: hybridPair,
            serialConsole: serialConsole
        )
        // `--work-dir` already names Liter8's mutable workspace. Do not append
        // another `.liter8` here: callers commonly pass `--work-dir .liter8`,
        // and doing so would silently create the confusing `.liter8/.liter8`.
        let contextFile = workDirectory.appendingPathComponent("context.json")
        try context.write(to: contextFile)
        var selectedEnvironment = workflowEnvironment
        for key in hybridUserlandEnvironmentKeys {
            selectedEnvironment.removeValue(forKey: key)
        }
        if action == "provision" || action == "prepare-rootfs" {
            guard let launchdSHA256 = profile.launchdSHA256 else {
                throw PatchfinderError.invalidFixture(
                    "firmware profile \(profile.id) has no reviewed launchd identity"
                )
            }
            selectedEnvironment["LITER8_LAUNCHD_SHA"] = launchdSHA256
            selectedEnvironment["LITER8_LAUNCHD_CACHE_SHA"] = profile.launchdCacheSHA256
            selectedEnvironment["LITER8_LAUNCHD_CACHE_DAEMONS"] = String(
                profile.launchdCacheDaemonCount
            )
            selectedEnvironment["LITER8_SETUP_METHODS"] = String(
                profile.setupControllerMethodCount
            )
        }
        if action == "finalize" {
            // The profile states whether the board's navigation needs
            // AssistiveTouch. Always export the value: finalize.sh refuses a
            // missing one instead of guessing a default.
            selectedEnvironment["LITER8_ENABLE_ASSISTIVE_TOUCH"] =
                profile.enableAssistiveTouch ? "1" : "0"
        }
        if profile.validationState == .experimental {
            selectedEnvironment["LITER8_EXPERIMENTAL_WORKFLOW"] = "1"
        }
        let isHybridIOS27 = action == "hybrid-provision"
            || workflowEnvironment["LITER8_HYBRID_IOS27"] == "1"
            || context.hybridUserland != nil
            || bootManifestUsesHybridKernelPlan(in: workDirectory)
        if isHybridIOS27, let (_, _, userlandProfile) = hybridPair {
            selectedEnvironment["LITER8_HYBRID_USERLAND_PROFILE"] = userlandProfile.id
            selectedEnvironment["LITER8_HYBRID_USERLAND_VERSION"] = userlandProfile.productVersion
            selectedEnvironment["LITER8_HYBRID_USERLAND_BUILD"] = userlandProfile.build
            if let userlandLaunchd = userlandProfile.launchdSHA256 {
                selectedEnvironment["LITER8_HYBRID_USERLAND_LAUNCHD_SHA"] = userlandLaunchd
            }
            selectedEnvironment["LITER8_HYBRID_USERLAND_CACHE_SHA"] = userlandProfile.launchdCacheSHA256
            selectedEnvironment["LITER8_HYBRID_USERLAND_CACHE_DAEMONS"] = String(
                userlandProfile.launchdCacheDaemonCount
            )
            selectedEnvironment["LITER8_HYBRID_USERLAND_SETUP_METHODS"] = String(
                userlandProfile.setupControllerMethodCount
            )
        }
        let resolvedPkgManager = pkgManager ?? PackageManager.defaultFor(
            productVersion: profile.productVersion,
            isHybridIOS27: isHybridIOS27
        )
        try FirmwareScriptRunner.run(
            action: action,
            workDirectory: workDirectory,
            python: python,
            resourceDirectory: resourceDirectory,
            ipswSource: sourceRoot,
            contextFile: contextFile,
            ticket: ticket,
            sshrdPayload: sshrdPayload,
            withSEP: withSEP,
            jbMode: jbMode,
            pkgManager: resolvedPkgManager,
            workflowEnvironment: selectedEnvironment
        )
    }

    /// Returns `true` when `workDirectory` holds a hybrid iOS 27 boot manifest
    /// (`Ramdisk/liter8-boot.json` or `boot/liter8-boot.json` with
    /// `"kernelPlan": "boot-hybrid-sep"`) or a prepared hybrid userland manifest
    /// (`prepare-bundle.json`, `hybrid-bundle.json`,
    /// `hybrid-overlay-manifest.json`, `preboot-stage/hybrid-cryptex-manifest.json`,
    /// or their counterparts under `hybrid-bundle/`).
    /// Checking the prepared hybrid manifests and `boot/liter8-boot.json` in
    /// addition to `Ramdisk/liter8-boot.json` keeps the hybrid default stable
    /// even after `fw get-rd` overwrites `Ramdisk/liter8-boot.json` with a
    /// restore-mode manifest.
    static func bootManifestUsesHybridKernelPlan(in workDirectory: URL) -> Bool {
        let bootManifestPaths = [
            ["Ramdisk", "liter8-boot.json"],
            ["boot", "liter8-boot.json"],
        ]
        for components in bootManifestPaths {
            if let manifestURL = regularNonSymlinkFile(at: components, under: workDirectory),
               let data = try? Data(contentsOf: manifestURL),
               let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
               (object["kernelPlan"] as? String) == "boot-hybrid-sep" {
                return true
            }
        }
        let hybridManifestPaths = [
            ["prepare-bundle.json"],
            ["hybrid-bundle.json"],
            ["hybrid-overlay-manifest.json"],
            ["preboot-stage", "hybrid-cryptex-manifest.json"],
            ["hybrid-bundle", "hybrid-bundle.json"],
            ["hybrid-bundle", "hybrid-overlay-manifest.json"],
            ["hybrid-bundle", "preboot-stage", "hybrid-cryptex-manifest.json"],
        ]
        for components in hybridManifestPaths {
            if regularNonSymlinkFile(at: components, under: workDirectory) != nil {
                return true
            }
        }
        return false
    }

    private static func regularNonSymlinkFile(
        at relativeComponents: [String],
        under root: URL
    ) -> URL? {
        var current = root
        for component in relativeComponents.dropLast() {
            current = current.appendingPathComponent(component, isDirectory: true)
            guard let values = try? current.resourceValues(
                forKeys: [.isSymbolicLinkKey, .isDirectoryKey]
            ),
                  values.isSymbolicLink != true,
                  values.isDirectory == true else {
                return nil
            }
        }
        guard let fileName = relativeComponents.last else { return nil }
        let fileURL = current.appendingPathComponent(fileName, isDirectory: false)
        guard let values = try? fileURL.resourceValues(
            forKeys: [.isSymbolicLinkKey, .isRegularFileKey]
        ),
              values.isSymbolicLink != true,
              values.isRegularFile == true else {
            return nil
        }
        return fileURL
    }

    private static let hybridUserlandEnvironmentKeys = [
        "LITER8_HYBRID_USERLAND_PROFILE",
        "LITER8_HYBRID_USERLAND_VERSION",
        "LITER8_HYBRID_USERLAND_BUILD",
        "LITER8_HYBRID_USERLAND_LAUNCHD_SHA",
        "LITER8_HYBRID_USERLAND_CACHE_SHA",
        "LITER8_HYBRID_USERLAND_CACHE_DAEMONS",
        "LITER8_HYBRID_USERLAND_SETUP_METHODS",
    ]

    static func matchingHybridProfiles(
        forBootProfile profile: DeviceWorkflowProfile,
        includeExperimental: Bool = false
    ) throws -> (hybrid: HybridWorkflowProfile, boot: DeviceWorkflowProfile, userland: DeviceWorkflowProfile)? {
        let matches = HybridWorkflowRegistry.profiles.filter {
            $0.bootProfileID == profile.id
                && ($0.validationState == .reviewed || includeExperimental)
        }
        guard matches.count == 1, let hybridProfile = matches.first else {
            return nil
        }
        let resolved = try HybridWorkflowRegistry.resolveProfiles(for: hybridProfile)
        return (hybrid: hybridProfile, boot: resolved.boot, userland: resolved.userland)
    }

    static func buildWorkflowContext(
        profile: DeviceWorkflowProfile,
        sourceRoot: URL,
        workDirectory: URL,
        hybridPair: (hybrid: HybridWorkflowProfile, boot: DeviceWorkflowProfile, userland: DeviceWorkflowProfile)?,
        serialConsole: Bool
    ) throws -> FirmwareWorkflowContext {
        if let hybridPair {
            let userlandDirName = hybridPair.userland.extractedDirectoryName
            if let manifestURL = regularNonSymlinkFile(
                at: [userlandDirName, "BuildManifest.plist"],
                under: workDirectory
            ),
               let data = try? Data(contentsOf: manifestURL),
               let identity = try? IPSWManifestInspector.parse(data),
               hybridPair.userland.supports(identity) {
                let userlandSourceRoot = workDirectory.appendingPathComponent(userlandDirName)
                return try FirmwareWorkflowContext.loadHybrid(
                    hybridProfile: hybridPair.hybrid,
                    bootSourceRoot: sourceRoot,
                    userlandSourceRoot: userlandSourceRoot,
                    serialConsole: serialConsole
                )
            }
        }
        return try FirmwareWorkflowContext.load(
            profile: profile,
            sourceRoot: sourceRoot,
            serialConsole: serialConsole
        )
    }
}
