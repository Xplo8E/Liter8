import ArgumentParser
import Darwin
import Foundation
import Liter8Core

struct ResolverOptions {
    var bootArguments: String?
    var panelID: UInt32?
    var json = false
    var recordsOutput: URL?
    /// Keep the shipped IM4P compression when re-encoding. Selected by the
    /// workflow profile's boot plan; see FirmwareArtifact.encoded.
    var preserveCompression = false

    /// Most resolvers take neither `--boot-args` nor `--pinot-id`. Rejecting them
    /// by name beats the old behaviour of reprinting the whole global usage block,
    /// which never said which option was the problem.
    func requireNoTuning(resolver: String) throws {
        guard bootArguments == nil, panelID == nil else {
            throw ValidationError(
                "\(resolver) accepts neither --boot-args nor --pinot-id"
            )
        }
    }
}

/// Keep the public CLI small while retaining descriptive internal resolver
/// names and fixture IDs. Adding a plan is one table entry, not another command
/// parser branch or usage line.
let resolverGroups: [String: [String: String]] = [
    "iboot": [
        "ibss-validate": IBSSValidateResolver.name,
        "ibss-bootargs": IBSSBootArgsResolver.name,
        "ibss-normal": IBSSNormalResolver.name,
        "ibss-restore": IBSSRestoreResolver.name,
        "ibec-restore": IBECRestoreResolver.name,
        "ibss-ramdisk": IBSSRamdiskResolver.name,
        "ibss-skip-display-init": IBSSSkipDisplayInitResolver.name,
        "ibec-ignore-pinot-failure": IBECPinotIgnoreFailureResolver.name,
        "ibec-force-pinot-id": IBECPinotForceIDResolver.name,
    ],
    "kernel": [
        "restore": KernelRestoreResolver.name,
        "ppl-trust-cache": KernelPPLTrustCacheResolver.name,
        "boot-policy": KernelBootPolicyResolver.name,
        "aks": KernelAKSResolver.name,
        "sep-silence": KernelSEPSilenceResolver.name,
        "sep": KernelSEPResolver.name,
        "credential-manager": KernelCredentialManagerResolver.name,
        "sandbox": KernelSandboxResolver.name,
        "sandbox-public": KernelSandboxCompatibilityResolver.name,
        "hybrid-sandbox": KernelHybridSandboxResolver.name,
        "hybrid-shared-region": KernelHybridSharedRegionResolver.name,
        "hybrid-mach-msg": KernelHybridMachMsgResolver.name,
        "hybrid-mach-port-guard": KernelHybridMachPortGuardResolver.name,
        "hybrid-sysctl": KernelHybridSysctlResolver.name,
        "hybrid-aks-passthrough": KernelHybridAKSPassthroughResolver.name,
        "hybrid-iomfb": KernelHybridIOMFBResolver.name,
        "hybrid-corecapture": KernelHybridCoreCaptureResolver.name,
        "hybrid-hid-event": KernelHybridHIDEventResolver.name,
        "hybrid-iogpu": KernelHybridIOGPUResolver.name,
        "hybrid-posix-spawn": KernelHybridPosixSpawnResolver.name,
        "hybrid-skywalk-schema": KernelHybridSkywalkSchemaResolver.name,
        "hybrid-skywalk-metadata": KernelHybridSkywalkMetadataResolver.name,
        "hybrid-skywalk-sysctls": KernelHybridSkywalkSysctlsResolver.name,
        "hybrid-skywalk-pbufpool": KernelHybridSkywalkPbufpoolResolver.name,
        "hybrid-priv-grant": KernelHybridPrivGrantResolver.name,
        "hybrid-iosurface": KernelHybridIOSurfaceResolver.name,
        "hybrid-iosurface-shared": KernelHybridIOSurfaceSharedResolver.name,
        "hybrid-iosurface-transaction": KernelHybridIOSurfaceTransactionResolver.name,
        "hybrid-battery-pack": KernelHybridBatteryPackResolver.name,
        "hybrid-haptics": KernelHybridHapticsResolver.name,
        "hybrid-workloop-flag": KernelHybridWorkloopFlagResolver.name,
        "hybrid-devmotion": KernelHybridDevMotionResolver.name,
        "hybrid-wake-gesture": KernelHybridWakeGestureResolver.name,
        "hybrid-vm-flags": KernelHybridVMFlagsResolver.name,
        "hybrid-gpu-role": KernelHybridGPURoleResolver.name,
        "hybrid-sandbox-builtin-profile": KernelHybridSandboxBuiltinProfileResolver.name,
        "ppl-allow-invalid": KernelPPLAllowInvalidResolver.name,
        "vm-fault-cs-bypass": KernelVMFaultCSBypassResolver.name,
        "vm-map-protect": KernelVMMapProtectResolver.name,
        "valeria": KernelValeriaResolver.name,
        "exception-port": KernelExceptionPortResolver.name,
        "mount-suid": KernelMountSuidResolver.name,
        "exec-setuid": KernelExecSetuidResolver.name,
        "tfp0": KernelTFP0Resolver.variantKey,
        "boot": KernelBootResolver.name,
        "boot-jit": KernelBootJITResolver.name,
        "boot-tfp0": KernelBootTFP0Resolver.name,
        "boot-sep": KernelBootWithSEPResolver.name,
        "boot-sep-tfp0": KernelBootWithSEPTFP0Resolver.name,
        "boot-hybrid-sep": KernelBootHybridSEPResolver.name,
        // Keep the public CLI spelling stable while the Swift type describes
        // the plan's real cross-build compatibility contract.
        "boot-public": KernelBootCompatibilityResolver.name,
        "diagnostic": KernelDiagnosticResolver.name,
    ],
    "txm": [
        "restore": TXMRestoreResolver.name,
        "boot": TXMBootResolver.name,
        "debug-mapping": TXMDebugMappingResolver.name,
        "boot-debug": TXMBootDebugResolver.name,
        "permissive-flags": TXMPermissiveFlagsResolver.name,
        "boot-permissive": TXMBootPermissiveResolver.name,
    ],
    "userland": [
        "restored-fdr": RestoredExternalResolver.name,
        "asr": ASRSignatureResolver.name,
        "coreauthd": CoreAuthDResolver.name,
        "ctkd": CTKDResolver.name,
        "mobileactivationd": MobileActivationDResolver.name,
        "commcenter": CommCenterDataActivationResolver.name,
        "dsc-a12-va-mask": DyldSharedCacheA12VAMaskResolver.name,
        "dsc-a12-baseband-boot-strategy": DyldSharedCacheA12BasebandBootStrategyResolver.name,
        "dsc-a12-telephony-capabilities": DyldSharedCacheA12TelephonyCapabilitiesResolver.name,
        "dsc-a12-camera-caps-data": DyldSharedCacheA12CameraCapsResolver.dataPlanName,
        "dsc-a12-camera-caps-avf": DyldSharedCacheA12CameraCapsResolver.avfPlanName,
        "dsc-a12-camera-caps-cm": DyldSharedCacheA12CameraCapsResolver.cmPlanName,
        "dsc-a12-camera-cva-cm": DyldSharedCacheA12CMCapturePipelineResolver.planName,
        "dsc-unencrypted-splashboard-protclass": DyldSharedCacheSplashBoardProtClassResolver.name,
    ],
    "devicetree": [
        "restore": DeviceTreePatchPlan.restore.rawValue,
        "normal": DeviceTreePatchPlan.normal.rawValue,
        "normal-sep": DeviceTreePatchPlan.normalWithSEP.rawValue,
        "normal-hybrid-sep": DeviceTreePatchPlan.normalHybridSEP.rawValue,
    ],
]

func resolverName(component: String, plan: String) -> String? {
    resolverGroups[component]?[plan]
}

/// Parse only the two resolver options we currently support. Keeping this tiny
/// avoids hiding patch semantics behind a command framework while the research
/// interface is still changing.
/// `--pinot-id` accepts decimal or `0x`-prefixed hex, which ArgumentParser cannot
/// express with a plain `UInt32` option.
struct PanelID: ExpressibleByArgument {
    let value: UInt32

    init?(argument: String) {
        guard let parsed = parseNumber(argument).flatMap({ UInt32(exactly: $0) }) else { return nil }
        value = parsed
    }
}

/// `--boot-args` and `--pinot-id`, shared by the commands that run a resolver.
/// Which resolvers actually accept them is enforced in `resolveRecords`.
struct ResolverTuningOptions: ParsableArguments {
    // `.unconditional` because a boot-argument literal normally begins with a
    // dash: this device boots `-v debug=0x2014e launchd_unsecure_cache=1 wdt=-1
    // serial=3`. Without it ArgumentParser treats the value as the next flag and
    // reports "Missing value for '--boot-args'", which breaks the option's main
    // use. The old parser took the next argument unconditionally.
    @Option(
        name: .customLong("boot-args"),
        parsing: .unconditional,
        help: ArgumentHelp(
            "Boot-argument literal, for the iBoot boot-args resolver.",
            valueName: "literal"
        )
    )
    var bootArguments: String?

    @Option(
        name: .customLong("pinot-id"),
        help: ArgumentHelp(
            "Display panel ID, decimal or 0x hex, for ibec-force-pinot-id.",
            valueName: "value"
        )
    )
    var panelID: PanelID?

    var resolverOptions: ResolverOptions {
        ResolverOptions(bootArguments: bootArguments, panelID: panelID?.value)
    }
}

/// Dispatch a named semantic resolver. Only the resolvers that take tuning are
/// built here; the rest reject it and go through `ResolverRegistry`. The
/// known-offset fixture registry lives elsewhere and is intentionally not
/// reachable from this function.
func resolveRecords(
    named name: String,
    in image: BinaryImage,
    options: ResolverOptions,
    inputURL: URL? = nil
) throws -> [PatchRecord] {
    switch name {
    case IBSSBootArgsResolver.name:
        guard options.panelID == nil else {
            throw ValidationError("\(name) accepts --boot-args but not --pinot-id")
        }
        return try IBSSBootArgsResolver(
            bootArguments: options.bootArguments ?? IBSSBootArgsResolver.normalBootArguments
        ).resolve(in: image)
    case IBECPinotForceIDResolver.name:
        guard options.bootArguments == nil else {
            throw ValidationError("\(name) does not accept --boot-args")
        }
        guard let panelID = options.panelID else {
            throw ValidationError("\(name) requires --pinot-id <value>")
        }
        return try IBECPinotForceIDResolver(panelID: panelID).resolve(in: image)
    case DyldSharedCacheA12CameraCapsResolver.avfPlanName:
        try options.requireNoTuning(resolver: name)
        guard let inputURL else {
            throw ValidationError("\(name) requires an input file path to locate sibling \(DyldSharedCacheA12CameraCapsResolver.dataSubcacheFilename)")
        }
        return try DyldSharedCacheA12CameraCapsResolver.resolveCode(
            in: image,
            siblingOf: inputURL,
            target: .avf
        )
    case DyldSharedCacheA12CameraCapsResolver.cmPlanName:
        try options.requireNoTuning(resolver: name)
        guard let inputURL else {
            throw ValidationError("\(name) requires an input file path to locate sibling \(DyldSharedCacheA12CameraCapsResolver.dataSubcacheFilename)")
        }
        return try DyldSharedCacheA12CameraCapsResolver.resolveCode(
            in: image,
            siblingOf: inputURL,
            target: .cm
        )
    case DyldSharedCacheA12CMCapturePipelineResolver.planName:
        try options.requireNoTuning(resolver: name)
        guard let inputURL else {
            throw ValidationError("\(name) requires an input file path to locate sibling \(DyldSharedCacheA12CMCapturePipelineResolver.dataSubcacheFilename)")
        }
        return try DyldSharedCacheA12CMCapturePipelineResolver.resolveSibling(
            in: image,
            siblingOf: inputURL
        )
    default:
        try options.requireNoTuning(resolver: name)
        return try ResolverRegistry.resolve(named: name, in: image)
    }
}

/// Accept `0x`-prefixed and decimal literals alike. Research notes quote file
/// offsets in hexadecimal, while some tables carry plain decimal.
func parseNumber(_ text: String) -> UInt64? {
    if text.hasPrefix("0x") || text.hasPrefix("0X") {
        return UInt64(text.dropFirst(2), radix: 16)
    }
    return UInt64(text, radix: 10)
}

func hex(_ value: UInt64) -> String { String(format: "0x%llx", value) }

/// Parse `<word>` or `<word>/<mask>` signature arguments. A bare word is
/// compared in full, which is how a freshly transcribed reference signature
/// behaves before any field is deliberately relaxed.
func parseMaskedWords(_ arguments: [String]) -> (values: [UInt32], masks: [UInt32])? {
    var values: [UInt32] = []
    var masks: [UInt32] = []
    for argument in arguments {
        let parts = argument.split(separator: "/", maxSplits: 1)
        guard let rawWord = parseNumber(String(parts[0])) else { return nil }
        var mask = UInt32.max
        if parts.count > 1 {
            guard let rawMask = parseNumber(String(parts[1])) else { return nil }
            mask = UInt32(truncatingIfNeeded: rawMask)
        }
        values.append(UInt32(truncatingIfNeeded: rawWord) & mask)
        masks.append(mask)
    }
    return (values, masks)
}

func printRecords(_ records: [PatchRecord], json: Bool) throws {
    if json {
        print(String(decoding: try encodedJSON(records), as: UTF8.self), terminator: "")
    } else {
        for record in records {
            print(String(
                format: "%@ %@: 0x%llx %@ -> %@",
                record.component,
                record.id,
                record.offset,
                record.originalBytes.hexadecimalString,
                record.replacementBytes.hexadecimalString
            ))
        }
    }
}

/// Encode the stable machine-readable format used by `resolve --json`,
/// `apply --records-out` and `fixture` manifests. Keeping one encoder prevents
/// the workflow's evidence file from drifting away from the interactive
/// resolver output.
func encodedJSON(_ value: some Encodable) throws -> Data {
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
    var data = try encoder.encode(value)
    data.append(0x0A)
    return data
}

func deviceTreePlan(named name: String) -> DeviceTreePatchPlan? {
    DeviceTreePatchPlan(rawValue: name)
}

func printDeviceTreeChanges(_ changes: [DeviceTreeChange]) {
    for change in changes {
        print("devicetree \(change.operation): \(change.path) [\(change.disposition.rawValue)]")
    }
}

/// Print profile selection before a potentially long kernel scan. This goes to
/// stderr so `--json` keeps stdout machine-readable. Unlike resolved records,
/// this write happens before scanning, so terminal users immediately see what
/// the tool selected instead of staring at a silent process.
func reportProfile(
    for image: BinaryImage,
    resolver: String,
    handle: FileHandle = .standardError
) {
    guard resolver.hasPrefix("kernel-") else { return }
    guard let profile = KernelResolverProfileRegistry.detect(in: image) else {
        handle.write(Data("firmware profile: unidentified\n".utf8))
        return
    }

    var lines = [
        "firmware profile: \(profile.id)",
        // Plural when a fingerprint covers several Apple build IDs: the
        // kernelcache cannot say which of them this artifact is.
        "  iOS/build\(profile.builds.count == 1 ? "" : "s"): \(profile.productVersion) "
            + "(\(profile.builds.joined(separator: ", ")))",
        "  boards: \(profile.boards.joined(separator: ", "))",
        "  component: \(profile.component)",
    ]
    let variantKey = KernelOptInResolvers.optInKey(forResolver: resolver) ?? resolver
    if let variants = profile.variants(for: variantKey) {
        lines.append("  signature variant: \(variants.signature) [\(variants.support.rawValue)]")
        lines.append("  payload variant: \(variants.payload)")
    } else {
        // Most kernel plans discover their sites from semantic anchors and
        // validate the original instructions before patching. They therefore
        // do not need a firmware-specific signature/payload variant entry.
        lines.append("  variant selection: generic semantic resolver")
    }
    handle.write(Data((lines.joined(separator: "\n") + "\n").utf8))
}

func printProfile(_ profile: KernelResolverProfile) {
    let buildLabel = profile.builds.count == 1 ? "build" : "builds"
    print("\(profile.id): iOS \(profile.productVersion), \(buildLabel) \(profile.builds.joined(separator: ", "))")
    print("  boards: \(profile.boards.joined(separator: ", "))")
    print("  component: \(profile.component)")
    for resolver in profile.resolverVariants.keys.sorted() {
        guard let variants = profile.resolverVariants[resolver] else { continue }
        print("  \(resolver): signatures=\(variants.signature), payload=\(variants.payload), status=\(variants.support.rawValue)")
    }
}

func printHybridProfile(_ profile: HybridWorkflowProfile) {
    print("\(profile.id):")
    print("  bootProfileID: \(profile.bootProfileID)")
    print("  userlandProfileID: \(profile.userlandProfileID)")
    print("  validationState: \(profile.validationState.rawValue)")
    print("  kernelPlanName: \(profile.kernelPlanName)")
    print("  requiresCryptexPrebootStaging: \(profile.requiresCryptexPrebootStaging)")
    print("  requiresDonorGraphicsOverlay: \(profile.requiresDonorGraphicsOverlay)")
    let unverified = profile.unverifiedSubsystems.isEmpty
        ? "none"
        : profile.unverifiedSubsystems.joined(separator: ", ")
    print("  unverifiedSubsystems: \(unverified)")
}
