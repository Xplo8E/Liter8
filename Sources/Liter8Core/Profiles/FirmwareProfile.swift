import Foundation

/// Names the resolver data selected for one firmware family.
///
/// Signatures and payloads are deliberately separate. A compiler update may
/// change the instructions used to locate a function while the patch itself
/// remains `mov w0, #0; ret`. Conversely, an ABI change may require a new
/// payload even when an anchor still resolves.
public struct ResolverVariantProfile: Equatable, Sendable {
    public enum Support: String, Equatable, Sendable {
        case supported
        case pendingResearch = "pending-research"
    }

    public let signature: String
    public let payload: String
    public let support: Support

    public init(signature: String, payload: String, support: Support = .supported) {
        self.signature = signature
        self.payload = payload
        self.support = support
    }
}

/// Kernel identity and resolver-variant selection for one known XNU build.
///
/// Apple build IDs such as `24A5390f` are not stored in a decompressed
/// kernelcache. The registry therefore detects the embedded XNU fingerprint
/// and maps it to build metadata plus the signature/payload variants that have
/// been recovered for individual kernel resolvers. This does not grant access
/// to the full device workflow; `DeviceWorkflowProfile` owns that decision.
///
/// What a fingerprint identifies is an XNU build, and that is deliberately not
/// the same thing as an Apple build ID: `24A435` and `24A437` both carry
/// `xnu-13432.2.10~2`, differing only in build metadata (host paths and
/// Mach-O UUIDs). `builds` is therefore a list. Reporting a single ID here
/// would be a claim the kernelcache does not support, and the whole point of
/// `detect` returning nil for unknown firmware is to avoid exactly that.
public struct KernelResolverProfile: Equatable, Sendable {
    public let id: String
    public let productVersion: String
    /// Every Apple build ID observed shipping this XNU fingerprint, in release
    /// order. More than one entry means the artifacts are indistinguishable by
    /// fingerprint alone, not that the profile is ambiguous.
    public let builds: [String]
    public let boards: [String]
    public let component: String
    public let embeddedFingerprint: String
    public let resolverVariants: [String: ResolverVariantProfile]
    /// Optional patch families this kernel leaves out of the composite boot
    /// plans, because they have not been ported to it. Naming one here is an
    /// explicit, reviewed decision; a kernel without a profile still has to
    /// resolve every family.
    public let omittedResolvers: Set<String>

    public init(
        id: String,
        productVersion: String,
        builds: [String],
        boards: [String],
        component: String,
        embeddedFingerprint: String,
        resolverVariants: [String: ResolverVariantProfile],
        omittedResolvers: Set<String> = []
    ) {
        self.id = id
        self.productVersion = productVersion
        self.builds = builds
        self.boards = boards
        self.component = component
        self.embeddedFingerprint = embeddedFingerprint
        self.resolverVariants = resolverVariants
        self.omittedResolvers = omittedResolvers
    }

    /// Whether this profile covers a specific Apple build ID.
    public func covers(build: String) -> Bool {
        builds.contains(build)
    }

    public func variants(for resolver: String) -> ResolverVariantProfile? {
        resolverVariants[resolver]
    }
}

private let tfp0Variant = ResolverVariantProfile(
    signature: KernelTFP0Resolver.signatureID,
    payload: KernelTFP0Resolver.payloadID
)

/// The two-word launch-constraint stub every measured n104 kernel keeps.
///
/// The pad-safe three-word stub is the default for a kernel with no registered
/// variant, but on these builds the two-word form is what was hardware- and
/// Python-reference-validated byte for byte, so nothing here may move. On a
/// padded `bti c; pacibsp` entry, which is what RC `24A435` and the 27.2/27.3
/// toolchains emit, it writes the same two words as the default and no fixture
/// moves either way.
private let launchConstraintsLegacyVariant = ResolverVariantProfile(
    signature: "amfi-launch-constraints-semantic-v1",
    payload: KernelAMFIResolver.LaunchConstraintsPayload.legacy.rawValue
)

/// The reviewed build-to-variant map.
///
/// This table contains no offsets. Offsets remain outputs of semantic
/// resolution and fixture-only verification oracles.
public enum KernelResolverProfileRegistry {
    public static let profiles: [KernelResolverProfile] = [
        KernelResolverProfile(
            // First A12 (T8020) profile. The credential-manager family is
            // recovered from this build's own kext metadata, so it is named
            // here; `acm-probe` of `ios18_7_12-22H390-acm-v1` against the
            // clean kernelcache matches 25 of 25 recorded entries exactly and
            // confirms `updateAnalytics` absent. tfp0 is resolver-verified on
            // the shared 22H390 kernelcache (signature
            // ios18_7_12-22H390-tfp0-v1, payload task-for-pid-zero-slide-v3),
            // but no device runtime run exists yet, so hardware boot remains
            // unverified and it is not named here as a hardware-validated
            // capability.
            //
            // Validation state: device-tested on iPhone XS Max (iPhone11,6 /
            // d331pap) across erase restore, SSHRD provisioning, normal boot,
            // repeat boot, --with-sep live SEPOS/activation/iCloud, domestic
            // software passcode, and RootHide mode. iPhone XS Max dual-SIM
            // (iPhone11,4 / d331ap) remains experimental.
            id: "ios18_7_12-22H390-d331",
            productVersion: "18.7.12",
            builds: ["22H390"],
            // One kernelcache serves all three iPhone 11 devices of the IPSW
            // (iPhone11,2/iPhone11,4/iPhone11,6). The boards are listed here
            // because the artifact cannot split them, not because each was
            // measured: components differ, the kernel does not.
            boards: ["d331ap", "d331pap"],
            component: "kernelcache.release.iphone11",
            embeddedFingerprint: "xnu-11417.140.69.706.66~1/RELEASE_ARM64_T8020",
            resolverVariants: [
                // Measured on 22H390: a live SSHRD boot reached launchd (PID 1)
                // and failed com.apple.restored_external with OS_REASON_EXEC,
                // matching the T8020 PPL loaded-trust-cache check. The helper
                // and its unique direct `cbz w0` / `mov w8, #8` caller were
                // measured on `kernelcache.release.iphone11`.
                KernelPPLTrustCacheResolver.name: ResolverVariantProfile(
                    signature: "t8020-loaded-trust-cache-xnu11417-v1",
                    payload: "loaded-trust-cache-true-v1"
                ),
                // T8020 (no TXM) rejects task_for_pid-allow and
                // com.apple.system-task-ports.control in PMAP_CS unless PPL
                // developer mode is enabled. Without this, pfwatch,
                // pfruntimeprobe (PosterBoard wallpaper repair) and
                // ellekit/loader are killed with SIGKILL on exec.
                KernelPPLRestrictedEntitlementsResolver.name: ResolverVariantProfile(
                    signature: "t8020-pmap-cs-devmode-xnu11417-v1",
                    payload: "allow-restricted-entitlements-v1"
                ),
                // Opt into T8020 PPL allow-invalid, vm_fault_enter cs_bypass,
                // and vm_map_protect RW->RX / disallow_new_exec relaxations so
                // runtime hooks (MSHookFunction/EKHook) and anonymous RW->RX
                // remaps (e.g. wiki.qaq.claude's s.dylib) are not stripped to
                // r--/rw- and killed with CODESIGNING / Invalid Page.
                KernelCodeSigningResolver.variantKey: ResolverVariantProfile(
                    signature: "t8020-codesign-invalid-xnu11417-v1",
                    payload: "allow-invalid-vm-map-protect-v1"
                ),
                // Embedded XNU mount_common() forces MNT_NOSUID (0x8) and drops
                // it from the caller cmdflags mask, so root's `mount -u -o suid`
                // leaves /private/var mounted nosuid. Opt into restoring suid
                // remounts on the verified 22H390 build.
                KernelMountSuidResolver.name: ResolverVariantProfile(
                    signature: KernelMountSuidResolver.supportedSignatureVariant,
                    payload: KernelMountSuidResolver.supportedPayloadVariant
                ),
                // Release arm64 XNU (SECURITY_RELEASE) compiles out CONFIG_SETUID
                // in exec_handle_sugid(), leaving P_SUGID set without updating
                // euid/svuid/egid/svgid even after /private/var clears MNT_NOSUID.
                KernelExecSetuidResolver.name: ResolverVariantProfile(
                    signature: KernelExecSetuidResolver.supportedSignatureVariant,
                    payload: KernelExecSetuidResolver.supportedPayloadVariant
                ),
                // Twenty-five methods, not twenty-six: `updateAnalytics` was
                // added to AppleSEPCredentialManager after 18.7.12 and is
                // recorded absent, which the resolver re-proves against the
                // image. The payload is unchanged - every method still returns
                // its status in w0. See KernelCredentialManagerSignatures.
                // See KernelCredentialManagerSignatures.release22H390V1.
                "kernel-credential-manager": ResolverVariantProfile(
                    signature: "ios18_7_12-22H390-acm-v1",
                    payload: "acm-return-success-v1"
                ),
                // Resolver-verified on the shared 22H390 kernelcache; no
                // device runtime run yet, so hardware boot is unverified.
                KernelTFP0Resolver.variantKey: ResolverVariantProfile(
                    signature: KernelTFP0Resolver.xnu11417SignatureID,
                    payload: KernelTFP0Resolver.payloadID
                ),
            ]
        ),
        KernelResolverProfile(
            id: "ios27-beta2-24A5370h-d421ap",
            productVersion: "27.0 beta 2",
            builds: ["24A5370h"],
            boards: ["d421ap", "d431ap"],
            component: "kernelcache.release.iphone12",
            embeddedFingerprint: "xnu-13432.0.5.502.4~1/RELEASE_ARM64_T8030",
            resolverVariants: [
                "kernel-credential-manager": ResolverVariantProfile(
                    signature: "ios27-early-beta-acm-v1",
                    payload: "acm-return-success-v1"
                ),
            ]
        ),
        KernelResolverProfile(
            id: "ios27-beta4-24A5390f-n104ap",
            productVersion: "27.0 beta 4",
            builds: ["24A5390f"],
            boards: ["n104ap"],
            component: "kernelcache.release.iphone12b",
            embeddedFingerprint: "xnu-13432.0.94.502.2~2/RELEASE_ARM64_T8030",
            resolverVariants: [
                // Measured: this build has no `bti c; pacibsp` pair anywhere, so
                // its entry is a bare PACIBSP. The two-word form is what its
                // committed 20-record fixture and the Python reference pin.
                KernelAMFIResolver.launchConstraintsVariantKey: launchConstraintsLegacyVariant,
                "kernel-credential-manager": ResolverVariantProfile(
                    signature: "ios27-early-beta-acm-v1",
                    payload: "acm-return-success-v1"
                ),
            ]
        ),
        KernelResolverProfile(
            // Named for the first build ID seen with this fingerprint. The name
            // is kept stable across later builds that share it, because it is
            // an identifier rather than a claim about which build is loaded.
            id: "ios27-24A435-n104ap",
            productVersion: "27.0 RC/release, 27.0.1",
            // 24A437 is 24A435 rebuilt: identical iBSS/iBEC, TXM and SPTM, and
            // a kernelcache differing only in build-host paths and Mach-O
            // UUIDs. All 198 resolved records land on identical offsets with
            // identical original bytes, so both share this profile's variants.
            //
            // 27.0.1 (24A446) is the same relationship measured again against
            // 24A437: iBSS, iBEC, SPTM and TXM are byte-identical, and the
            // kernelcache differs in 6189 bytes spread over 778 runs, every one
            // of them inside __TEXT (one LC_UUID), __PRELINK_TEXT (kext LC_UUIDs
            // and `built <date> <time>` strings) or __PRELINK_INFO
            // (DTPlatformBuild 24A429 -> 24A440). Not one differing byte lands
            // in __TEXT_EXEC or __TEXT_BOOT_EXEC, and all 501 records resolved
            // by the ten kernel plans match 24A437 on id, offset, original bytes
            // and replacement bytes.
            builds: ["24A435", "24A437", "24A446"],
            boards: ["n104ap", "d421ap", "d431ap"],
            component: "kernelcache.release.iphone12b",
            embeddedFingerprint: "xnu-13432.2.10~2/RELEASE_ARM64_T8030",
            resolverVariants: [
                KernelAMFIResolver.launchConstraintsVariantKey: launchConstraintsLegacyVariant,
                // All 26 release method bodies are now recorded in
                // KernelCredentialManagerSignatures.release24A435V1, recovered
                // from com.apple.driver.AppleSEPCredentialManager and checked to
                // keep beta 4's relative order.
                "kernel-credential-manager": ResolverVariantProfile(
                    signature: "ios27-24A435-acm-v1",
                    payload: "acm-return-success-v1"
                ),
                KernelTFP0Resolver.variantKey: tfp0Variant,
            ]
        ),
        KernelResolverProfile(
            id: "ios272-24B5084k-n104ap",
            productVersion: "27.2 beta 1",
            builds: ["24B5084k"],
            boards: ["n104ap"],
            component: "kernelcache.release.iphone12b",
            embeddedFingerprint: "xnu-13432.40.144.0.1~55/RELEASE_ARM64_T8030",
            resolverVariants: [
                KernelAMFIResolver.launchConstraintsVariantKey: launchConstraintsLegacyVariant,
                // A separate family from 24A435 even though 23 of its 26 shapes
                // still match: only cmdContextV3 changed, and recording that as
                // a shared variant would let either build's shapes stand in for
                // the other's. The payload is unchanged because the patch is
                // the same one, "return success without running the body".
                "kernel-credential-manager": ResolverVariantProfile(
                    signature: "ios272-24B5084k-acm-v1",
                    payload: "acm-return-success-v1"
                ),
                KernelTFP0Resolver.variantKey: tfp0Variant,
            ]
        ),
        KernelResolverProfile(
            // A separate profile from beta 1 because the fingerprint differs,
            // which is what detection keys on. The two seeds cannot share one
            // entry the way 24A435 and 24A437 do: those carry the same XNU
            // string, these do not.
            id: "ios272b2-24B5089g-n104ap",
            productVersion: "27.2 beta 2",
            builds: ["24B5089g"],
            boards: ["n104ap"],
            component: "kernelcache.release.iphone12b",
            embeddedFingerprint: "xnu-13432.40.162~93/RELEASE_ARM64_T8030",
            resolverVariants: [
                KernelAMFIResolver.launchConstraintsVariantKey: launchConstraintsLegacyVariant,
                // Shape-identical to beta 1, recorded separately because the
                // raw words differ in the fields masked as layout drift. See
                // KernelCredentialManagerSignatures.release24B5089gV1.
                "kernel-credential-manager": ResolverVariantProfile(
                    signature: "ios272b2-24B5089g-acm-v1",
                    payload: "acm-return-success-v1"
                ),
                KernelTFP0Resolver.variantKey: tfp0Variant,
            ]
        ),
        KernelResolverProfile(
            // Third 27.2 seed, third XNU string, so a third profile.
            id: "ios272b3-24B5099f-n104ap",
            productVersion: "27.2 beta 3",
            builds: ["24B5099f"],
            boards: ["n104ap"],
            component: "kernelcache.release.iphone12b",
            embeddedFingerprint: "xnu-13432.40.177.0.3~16/RELEASE_ARM64_T8030",
            resolverVariants: [
                KernelAMFIResolver.launchConstraintsVariantKey: launchConstraintsLegacyVariant,
                // Shape-identical to both earlier seeds, recorded separately
                // for the same reason beta 2 was. See
                // KernelCredentialManagerSignatures.release24B5099fV1.
                "kernel-credential-manager": ResolverVariantProfile(
                    signature: "ios272b3-24B5099f-acm-v1",
                    payload: "acm-return-success-v1"
                ),
                KernelTFP0Resolver.variantKey: tfp0Variant,
            ]
        ),
        KernelResolverProfile(
            // Fourth 27.2 seed, fourth XNU string.
            id: "ios272b4-24B5110a-n104ap",
            productVersion: "27.2 beta 4",
            builds: ["24B5110a"],
            boards: ["n104ap"],
            component: "kernelcache.release.iphone12b",
            embeddedFingerprint: "xnu-13432.42.3~13/RELEASE_ARM64_T8030",
            resolverVariants: [
                KernelAMFIResolver.launchConstraintsVariantKey: launchConstraintsLegacyVariant,
                // Shape-identical to beta 3; see
                // KernelCredentialManagerSignatures.release24B5110aV1.
                "kernel-credential-manager": ResolverVariantProfile(
                    signature: "ios272b4-24B5110a-acm-v1",
                    payload: "acm-return-success-v1"
                ),
                KernelTFP0Resolver.variantKey: tfp0Variant,
            ]
        ),
        KernelResolverProfile(
            // The 27.2 release build, and the fifth distinct 27.2 XNU string.
            // It shares beta 4's base version and differs only in the build
            // suffix (~28 against ~13), but `detect` matches the whole string,
            // so that is a different fingerprint and needs its own entry.
            //
            // 24B156 (27.2.1) is this build's point release and the 24A446
            // relationship again: byte-identical kernelcache apart from
            // UUID/version metadata, identical records on both caches.
            // One ACM family, in `builds` together, like 24A435/24A437/24A446.
            id: "ios272-24B119-n104ap",
            productVersion: "27.2, 27.2.1",
            builds: ["24B119", "24B156"],
            // The 11 Pro and Pro Max ship a different kernelcache from the
            // iPhone 11 (`kernelcache.release.iphone12`, 67862528 bytes against
            // iphone12b's 67796992) but it embeds the same XNU string, and so
            // does the SE 2nd generation's own `kernelcache.release.iphone12c`
            // (67158016 bytes on 24B156). Full surveys were run against both
            // Pro and d79 caches: every applicable plan resolves with the
            // record counts this build produces on n104, so `detect` selects
            // this profile for all four boards. They cannot be split into
            // separate entries: two profiles sharing one fingerprint make
            // `detect` return nil for both.
            //
            // Measured on the iPhone12,3/iPhone12,5 24B119 IPSW rather than
            // assumed from the shared build ID. Every kernel plan resolves on
            // the Pro kernelcache with the record count this build produces on
            // n104: credential-manager 52, sep 32, sandbox 46, restore 20,
            // boot 169, aks 22, diagnostic 42, valeria 15. `acm-probe` against
            // ios272-24B119-acm-v1 reports 24/26 exact with only the two
            // scored entries ambiguous, which is what a family looks like on
            // the build it was recorded from. Offsets differ between the two
            // kernelcaches, as they must: they are rediscovered per image.
            boards: ["n104ap", "d421ap", "d431ap", "d79ap"],
            component: "kernelcache.release.iphone12b",
            embeddedFingerprint: "xnu-13432.42.3~28/RELEASE_ARM64_T8030",
            resolverVariants: [
                KernelAMFIResolver.launchConstraintsVariantKey: launchConstraintsLegacyVariant,
                // Shape-identical to beta 4; see
                // KernelCredentialManagerSignatures.release24B119V1.
                "kernel-credential-manager": ResolverVariantProfile(
                    signature: "ios272-24B119-acm-v1",
                    payload: "acm-return-success-v1"
                ),
                KernelTFP0Resolver.variantKey: tfp0Variant,
            ]
        ),
        KernelResolverProfile(
            // First 27.3 seed, sixth distinct 27.x XNU string, so a new
            // profile. Both shipped IPSWs were measured, not assumed from the
            // shared build ID: the iPhone 11 kernelcache
            // (`kernelcache.release.iphone12b`, 69304320 bytes) and the 11
            // Pro / Pro Max kernelcache (`kernelcache.release.iphone12`,
            // 69369856 bytes) embed the same XNU string, so `detect` selects
            // one profile for all three boards and they cannot be split into
            // separate entries: two profiles sharing one fingerprint make
            // `detect` return nil for both.
            //
            // Measured per kernelcache. On the Pro image every applicable
            // plan resolves with the same record counts the iPhone 11
            // kernelcache produces (credential-manager via acm-probe against
            // ios273b1-24C5037i-acm-v1, sep 32, sandbox 46, restore 20,
            // aks 22, diagnostic 42, valeria 15); the survey total differs by
            // one record only because the Pro iBEC carries no
            // pinot-panel-id, which skips ibec-ignore-pinot-failure.
            //
            // Validation state: static resolution against clean inputs only.
            // No device run of any kind has happened on this build - no
            // restore, no SSHRD, no boot. It resolves; nothing has booted it.
            id: "ios273b1-24C5037i-n104ap",
            productVersion: "27.3 beta 1",
            builds: ["24C5037i"],
            boards: ["n104ap", "d421ap", "d431ap"],
            component: "kernelcache.release.iphone12b",
            embeddedFingerprint: "xnu-13432.60.57~17/RELEASE_ARM64_T8030",
            resolverVariants: [
                KernelAMFIResolver.launchConstraintsVariantKey: launchConstraintsLegacyVariant,
                // Shape-identical to 27.2 release: acm-probe of the 24B119
                // family matches 24/26 exact with only the two scored entries
                // ambiguous, and the positional rails hold at the same
                // deltas. Recorded separately because the raw words differ in
                // the masked fields. See
                // KernelCredentialManagerSignatures.release24C5037iV1.
                "kernel-credential-manager": ResolverVariantProfile(
                    signature: "ios273b1-24C5037i-acm-v1",
                    payload: "acm-return-success-v1"
                ),
                KernelTFP0Resolver.variantKey: tfp0Variant,
            ]
        ),
        KernelResolverProfile(
            // iOS 27.3 public release, a new XNU string on this component.
            // Both shipped kernelcaches were measured: the iPhone 11
            // kernelcache.release.iphone12b (68091904 bytes) and the 11
            // Pro/Pro Max kernelcache.release.iphone12 (68124672 bytes)
            // embed the same XNU string, so one profile covers all three
            // boards and they cannot be split without making `detect`
            // ambiguous. Every applicable plan resolves with the same
            // record counts on both images (sep 32, sandbox 46, restore 20,
            // aks 22, diagnostic 42, valeria 15, boot 169, boot-tfp0 140,
            // credential-manager 52); the Pro survey total differs only by
            // its iBEC carrying no pinot-panel-id, which skips
            // ibec-ignore-pinot-failure. Static resolution against clean
            // inputs only; no device run of any kind on this build.
            //
            // 24C101 (27.3.1) is this build's point release and the 24B156
            // relationship again: the shipped kernelcache is byte-identical
            // to 24C69's apart from the LC_UUID and the embedded build
            // strings (897 differing bytes in 68091904, all in those two
            // regions), so it joins `builds` with the same ACM family. One
            // survey on its own tree confirms every plan resolves with this
            // build's counts.
            id: "ios273-24C69-n104ap",
            productVersion: "27.3, 27.3.1",
            builds: ["24C69", "24C101"],
            boards: ["n104ap", "d421ap", "d431ap"],
            component: "kernelcache.release.iphone12b",
            embeddedFingerprint: "xnu-13432.62.1~10/RELEASE_ARM64_T8030",
            resolverVariants: [
                // Shape-identical to 27.3 beta 1; raw words differ only in
                // the masked fields. See
                // KernelCredentialManagerSignatures.release24C69V1.
                "kernel-credential-manager": ResolverVariantProfile(
                    signature: "ios273-24C69-acm-v1",
                    payload: "acm-return-success-v1"
                ),
                KernelTFP0Resolver.variantKey: tfp0Variant,
            ]
        ),
        KernelResolverProfile(
            // iOS 27.4 beta 1, a new XNU string on this component. Both
            // shipped kernelcaches were measured: the iPhone 11
            // kernelcache.release.iphone12b (69386240 bytes) and the 11
            // Pro/Pro Max kernelcache.release.iphone12 (69435392 bytes)
            // embed the same XNU string, so one profile covers all three
            // boards and they cannot be split without making `detect`
            // ambiguous. Every applicable plan resolves with the same
            // record counts on both images (sep 32, sandbox 46, restore 20,
            // aks 22, diagnostic 42, valeria 15, boot 169, boot-tfp0 140,
            // credential-manager 52); the Pro survey total differs only by
            // its iBEC carrying no pinot-panel-id. Static resolution
            // against clean inputs only; no device run of any kind on this
            // build.
            id: "ios274b1-24D5036h-n104ap",
            productVersion: "27.4 beta 1",
            builds: ["24D5036h"],
            boards: ["n104ap", "d421ap", "d431ap"],
            component: "kernelcache.release.iphone12b",
            embeddedFingerprint: "xnu-13432.80.42~40/RELEASE_ARM64_T8030",
            resolverVariants: [
                // Shape-identical to 27.3; raw words differ only in the
                // masked fields. See
                // KernelCredentialManagerSignatures.release24D5036hV1.
                "kernel-credential-manager": ResolverVariantProfile(
                    signature: "ios274b1-24D5036h-acm-v1",
                    payload: "acm-return-success-v1"
                ),
                KernelTFP0Resolver.variantKey: tfp0Variant,
            ]
        ),
    ]

    /// Detect a profile using evidence embedded in the artifact itself.
    /// Returning nil is intentional: unknown firmware must never be silently
    /// labelled as one of the reviewed builds.
    public static func detect(in image: BinaryImage) -> KernelResolverProfile? {
        // Every registered XNU fingerprint begins with "xnu-". Finding that
        // shared prefix once avoids scanning a 55-70 MB kernelcache once per
        // profile while still checking every profile for ambiguity.
        let prefix = Data("xnu-".utf8)
        let prefixBytes = Array("xnu-".utf8)
        var xnuProfiles: [(profile: KernelResolverProfile, bytes: [UInt8])] = []
        var otherProfiles: [KernelResolverProfile] = []
        for profile in profiles {
            let utf8 = Array(profile.embeddedFingerprint.utf8)
            if utf8.starts(with: prefixBytes) {
                xnuProfiles.append((profile, utf8))
            } else {
                otherProfiles.append(profile)
            }
        }

        var matchedIDs: Set<String> = []
        var matches: [KernelResolverProfile] = []
        if !xnuProfiles.isEmpty {
            let hits = image.findAll(prefix)
            image.withRawBuffer { raw in
                guard let base = raw.baseAddress else { return }
                let total = raw.count
                for hit in hits {
                    let start = Int(hit)
                    for entry in xnuProfiles where !matchedIDs.contains(entry.profile.id) {
                        let len = entry.bytes.count
                        guard start + len <= total else { continue }
                        let equal = entry.bytes.withUnsafeBytes { needle in
                            memcmp(base.advanced(by: start), needle.baseAddress, len) == 0
                        }
                        if equal {
                            matchedIDs.insert(entry.profile.id)
                            matches.append(entry.profile)
                        }
                    }
                    if matchedIDs.count == xnuProfiles.count { break }
                }
            }
        }
        for profile in otherProfiles where image.contains(utf8: profile.embeddedFingerprint) {
            matches.append(profile)
        }
        return matches.count == 1 ? matches[0] : nil
    }
}
