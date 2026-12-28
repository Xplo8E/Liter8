import Foundation

/// Joins independently resolved kernel patch families in their canonical write
/// order.
///
/// Resolution is intentionally kept out of this helper. Production resolvers
/// still discover every component themselves, while fixture tests can validate
/// the exact same composition without rescanning a large kernelcache merely to
/// concatenate records they have already verified.
enum KernelBootPlanComposer {
    static func compose(
        restore: [PatchRecord],
        bootPolicy: [PatchRecord],
        sep: [PatchRecord],
        credentialManager: [PatchRecord],
        sandbox: [PatchRecord],
        valeria: [PatchRecord]
    ) -> [PatchRecord] {
        restore + bootPolicy + sep + credentialManager + sandbox + valeria
    }
}

/// Complete normal-boot kernel plan.
///
/// Keeping composition here, rather than teaching individual resolvers about
/// one another, preserves the useful diagnostic boundaries: each component can
/// still be resolved and verified alone, while this command produces the exact
/// image consumed by the normal boot chain.
public struct KernelBootResolver: Sendable {
    public static let name = "kernel-boot"
    public init() {}

    public func resolve(in image: BinaryImage) throws -> [PatchRecord] {
        try KernelBootPlanComposer.compose(
            restore: KernelRestoreResolver().resolve(in: image),
            bootPolicy: KernelBootPolicyResolver().resolve(in: image),
            sep: KernelSEPResolver().resolve(in: image),
            credentialManager: KernelCredentialManagerResolver().resolve(in: image),
            sandbox: KernelSandboxResolver().resolve(in: image),
            valeria: KernelValeriaResolver.compositeRecords(in: image)
        )
    }
}

/// Device-reviewed compatibility plan for the public Liter8 boot workflow.
///
/// This deliberately omits the later 35-record scoped vnode-open shim. It is
/// the stable normal-boot plan and includes the Valeria inactive-owner repair.
/// The compatibility contract is the selected patch set, not one firmware
/// build or a table of fixed offsets.
public struct KernelBootCompatibilityResolver: Sendable {
    public static let name = "kernel-boot-compatibility"
    public init() {}

    public func resolve(in image: BinaryImage) throws -> [PatchRecord] {
        try KernelBootPlanComposer.compose(
            restore: KernelRestoreResolver().resolve(in: image),
            bootPolicy: KernelBootPolicyResolver().resolve(in: image),
            sep: KernelSEPResolver().resolve(in: image),
            credentialManager: KernelCredentialManagerResolver().resolve(in: image),
            sandbox: KernelSandboxCompatibilityResolver().resolve(in: image),
            valeria: KernelValeriaResolver.compositeRecords(in: image)
        )
    }
}

/// Opt-in normal-boot plan that also lets running processes modify their own
/// code pages, which runtime tweak injection (ElleKit function hooks) needs.
///
/// This is `boot-public` plus the code-signing-invalid patches. It is kept
/// separate because those patches weaken the code-signing guarantee for every
/// process, so a boot opts into them explicitly rather than getting them in the
/// reviewed default. The extra records resolve only on a kernel profile that
/// registers the `kernel-codesign-invalid` variant; on any other kernel those
/// add nothing.
///
/// It also clears the exception-port behavior enforcement byte, because the
/// trust-cache patches make every app a platform binary and platform binaries
/// are killed for registering `EXCEPTION_DEFAULT` handlers, which crash SDKs do.
public struct KernelBootJITResolver: Sendable {
    public static let name = "kernel-boot-jit"
    public init() {}

    public func resolve(in image: BinaryImage) throws -> [PatchRecord] {
        try KernelBootCompatibilityResolver().resolve(in: image)
            + KernelCodeSigningResolver.requiredRecords(in: image)
            + KernelExceptionPortResolver().resolve(in: image)
    }
}

/// Normal boot with the profile-gated tfp0 patches.
public struct KernelBootTFP0Resolver: Sendable {
    public static let name = "kernel-boot-tfp0"
    public init() {}

    public func resolve(in image: BinaryImage) throws -> [PatchRecord] {
        let tfp0 = try KernelTFP0Resolver.requiredRecords(in: image)
        return try KernelBootJITResolver().resolve(in: image) + tfp0
    }
}

/// Opt-in A13 research plan intended to preserve hardware SEPOS access. Only
/// the ephemeral system-bag lock/device-state replies are synthesized; other
/// AKS calls retain their original kernel path. Device behavior is unverified.
public struct KernelBootWithSEPResolver: Sendable {
    public static let name = "kernel-boot-sep"
    public init() {}

    public func resolve(in image: BinaryImage) throws -> [PatchRecord] {
        try KernelBootPlanComposer.compose(
            restore: KernelRestoreResolver().resolve(in: image),
            bootPolicy: KernelBootPolicyResolver().resolve(in: image),
            sep: KernelAKSSelector7PassthroughResolver().resolve(in: image)
                + KernelSEPSilenceResolver().resolve(in: image),
            credentialManager: KernelCredentialManagerResolver().resolve(in: image),
            sandbox: KernelSandboxCompatibilityResolver().resolve(in: image),
            valeria: KernelValeriaResolver.compositeRecords(in: image)
        )
            + KernelCodeSigningResolver.requiredRecords(in: image)
            + KernelExceptionPortResolver().resolve(in: image)
    }
}

/// 24C101 research discriminator: retain the live-SEP selector shim but skip
/// only the AKSUserClient::start virtual call that the reviewed boot-jit plan
/// skips. All other boot-sep records remain identical. A boot here would
/// implicate that start call; it would not by itself establish SEP service.
public struct KernelBootWithSEPStartSkipResolver: Sendable {
    public static let name = "kernel-boot-sep-start-skip"
    public init() {}

    public func resolve(in image: BinaryImage) throws -> [PatchRecord] {
        try KernelBootWithSEPResolver().resolve(in: image)
            + [KernelAKSResolver.startSkipRecord(
                in: image, layout: MachOLayout(image: image)
            )]
    }
}

/// Opt-in 24C101 candidate for a gate-held SKS service wait. It retains the
/// stock AKS client registration and the live-SEP plan, changing only the
/// unlimited lazy endpoint lookup to a poll. The device boot reached
/// SpringBoard but later panicked after repeated missing-SKS errors; this
/// remains a diagnostic, not a usable live-SEP fix.
public struct KernelBootWithSEPEndpointWaitPollResolver: Sendable {
    public static let name = "kernel-boot-sep-endpoint-poll"
    public init() {}

    public func resolve(in image: BinaryImage) throws -> [PatchRecord] {
        try KernelBootWithSEPResolver().resolve(in: image)
            + [KernelAKSResolver.endpointWaitPollRecord(
                in: image, layout: MachOLayout(image: image)
            )]
    }
}

/// Terminal direct test of the SEP runtime advertisement boundary. The
/// diagnostic endpoint poll permits boot progress; A21 traps on the first
/// valid opcode-0 name advertisement with ID in W8 and name in W9.
public struct KernelBootWithSEPEndpointWaitPollDiscoveryNameTrapResolver: Sendable {
    public static let name = "kernel-boot-sep-endpoint-poll-discovery-name-trap"
    public init() {}

    public func resolve(in image: BinaryImage) throws -> [PatchRecord] {
        try KernelBootWithSEPEndpointWaitPollResolver().resolve(in: image)
            + [KernelAKSResolver.discoveryNameAdvertisementTrapRecord(
                in: image, layout: MachOLayout(image: image)
            )]
    }
}

/// Terminal direct test of the mailbox routing boundary before Discovery.
/// A22 captures a mode-4 switch, or A23 captures the first normally routed
/// 0xfd word. Both copy the complete received word to X0 before BRK.
public struct KernelBootWithSEPEndpointWaitPollMailboxRoutingTrapsResolver: Sendable {
    public static let name = "kernel-boot-sep-endpoint-poll-mailbox-routing-traps"
    public init() {}

    public func resolve(in image: BinaryImage) throws -> [PatchRecord] {
        try KernelBootWithSEPEndpointWaitPollResolver().resolve(in: image)
            + KernelAKSResolver.mailboxRoutingTrapRecords(
                in: image, layout: MachOLayout(image: image)
            )
    }
}

/// 24C101 research discriminator: retain the reviewed boot-jit inline AKS
/// externalMethod stub while leaving AKSUserClient::start's indirect call
/// intact. This is the other one-variable cell against boot-jit, and tests
/// whether the stock start call can coexist with the old AKS stub.
public struct KernelBootJITWithAKSStartResolver: Sendable {
    public static let name = "kernel-boot-jit-aks-start"
    public init() {}

    public func resolve(in image: BinaryImage) throws -> [PatchRecord] {
        let reviewed = try KernelBootJITResolver().resolve(in: image)
        let startID = "kernel.aks.start.sep-call"
        guard reviewed.filter({ $0.id == startID }).count == 1 else {
            throw PatchfinderError.invalidFixture(
                "reviewed boot-jit plan has no unique AKS start-call record"
            )
        }
        return reviewed.filter { $0.id != startID }
    }
}

/// 24C101 research discriminator: keep AKS workloop event-source registration
/// but bypass only the following conditional provider helper. The reviewed
/// inline externalMethod stub remains, so a boot result isolates this part of
/// AppleKeyStoreUserClient::start from the selector shim.
public struct KernelBootJITWithAKSStartSkipHelperResolver: Sendable {
    public static let name = "kernel-boot-jit-aks-start-skip-helper"
    public init() {}

    public func resolve(in image: BinaryImage) throws -> [PatchRecord] {
        try KernelBootJITWithAKSStartResolver().resolve(in: image)
            + [KernelAKSResolver.startSkipConditionalHelperRecord(
                in: image, layout: MachOLayout(image: image)
            )]
    }
}

/// Exact-24C101 return test for the failed stock-AKS-start boot-jit cell.
/// Only the instruction after addEventSource changes, to BRK #0xA13. A visible
/// breakpoint panic means the call returned; silence remains ambiguous until
/// the same marker is calibrated on the start-skipping control below.
public struct KernelBootJITWithAKSStartReturnTrapResolver: Sendable {
    public static let name = "kernel-boot-jit-aks-start-return-trap"
    public init() {}

    public func resolve(in image: BinaryImage) throws -> [PatchRecord] {
        let marker = try KernelAKSResolver.startReturnTrapRecord(
            in: image, layout: MachOLayout(image: image)
        )
        return try KernelBootJITWithAKSStartResolver().resolve(in: image) + [marker]
    }
}

/// Causal test for the same candidate using the calibrated A13 marker. The
/// stock addEventSource call remains intact; only the endpoint wait argument
/// differs from the previously stalled return-trap set.
public struct KernelBootJITWithAKSStartEndpointWaitPollReturnTrapResolver: Sendable {
    public static let name = "kernel-boot-jit-aks-start-endpoint-poll-return-trap"
    public init() {}

    public func resolve(in image: BinaryImage) throws -> [PatchRecord] {
        try KernelBootJITWithAKSStartReturnTrapResolver().resolve(in: image)
            + [KernelAKSResolver.endpointWaitPollRecord(
                in: image, layout: MachOLayout(image: image)
            )]
    }
}

/// Direct stock-start diagnostic for the suspected gate owner. The existing
/// post-call A13 remains, while A20 traps at the lazy SKS service wait entry
/// and records the callers before any unlimited sleep can begin.
public struct KernelBootJITWithAKSStartEndpointWaitEntryTrapResolver: Sendable {
    public static let name = "kernel-boot-jit-aks-start-endpoint-wait-entry-trap"
    public init() {}

    public func resolve(in image: BinaryImage) throws -> [PatchRecord] {
        try KernelBootJITWithAKSStartReturnTrapResolver().resolve(in: image)
            + [KernelAKSResolver.endpointWaitEntryTrapRecord(
                in: image, layout: MachOLayout(image: image)
            )]
    }
}

/// Exact-24C101 entry test against the failed stock-start return-trap set.
/// Its only record delta is BRK #0xA14 in place of the client start BLRAA.
/// The existing post-call BRK #0xA13 remains for a one-instruction comparison.
public struct KernelBootJITWithAKSStartEntryTrapResolver: Sendable {
    public static let name = "kernel-boot-jit-aks-start-entry-trap"
    public init() {}

    public func resolve(in image: BinaryImage) throws -> [PatchRecord] {
        let marker = try KernelAKSResolver.startEntryTrapRecord(
            in: image, layout: MachOLayout(image: image)
        )
        return try KernelBootJITWithAKSStartReturnTrapResolver().resolve(in: image) + [marker]
    }
}

/// Exact-24C101 lock preflight against the failed stock-start return-trap
/// set. Only the BLRAA call changes to a direct BL to tryCloseGate; the
/// calibrated BRK #0xA13 remains and prints the returned X0 status.
public struct KernelBootJITWithAKSStartLockProbeResolver: Sendable {
    public static let name = "kernel-boot-jit-aks-start-lock-probe"
    public init() {}

    public func resolve(in image: BinaryImage) throws -> [PatchRecord] {
        let probe = try KernelAKSResolver.startLockProbeRecord(
            in: image, layout: MachOLayout(image: image)
        )
        return try KernelBootJITWithAKSStartReturnTrapResolver().resolve(in: image) + [probe]
    }
}

/// Exact-24C101 terminal client-callsite snapshot after the lock preflight
/// returned busy. It replaces four stock start instructions with owner/thread
/// loads and BRK #0xA19; no common workloop/provider path is instrumented.
public struct KernelBootJITWithAKSStartLockOwnerProbeResolver: Sendable {
    public static let name = "kernel-boot-jit-aks-start-lock-owner-probe"
    public init() {}

    public func resolve(in image: BinaryImage) throws -> [PatchRecord] {
        try KernelBootJITWithAKSStartResolver().resolve(in: image)
            + KernelAKSResolver.startLockOwnerProbeRecords(
                in: image, layout: MachOLayout(image: image)
            )
    }
}

/// Exact-24C101 terminal client-callsite comparison of the workloop gate
/// owner with its stored worker thread. This adds only four A1C probe records
/// to the stock-start boot-jit cell; it cannot test registration completion.
public struct KernelBootJITWithAKSStartOwnerVsWorkerProbeResolver: Sendable {
    public static let name = "kernel-boot-jit-aks-start-owner-vs-worker-probe"
    public init() {}

    public func resolve(in image: BinaryImage) throws -> [PatchRecord] {
        try KernelBootJITWithAKSStartResolver().resolve(in: image)
            + KernelAKSResolver.startOwnerVsWorkerProbeRecords(
                in: image, layout: MachOLayout(image: image)
            )
    }
}

/// Exact-24C101 terminal comparison of the workloop gate owner with the
/// provider's separate queue-drain thread. Five guarded client instructions
/// replace the stock addEventSource path; equality cannot identify which
/// queued command, including type 1 versus type 5, held the gate.
public struct KernelBootJITWithAKSStartOwnerVsProviderWorkerProbeResolver: Sendable {
    public static let name = "kernel-boot-jit-aks-start-owner-vs-provider-worker-probe"
    public init() {}

    public func resolve(in image: BinaryImage) throws -> [PatchRecord] {
        try KernelBootJITWithAKSStartResolver().resolve(in: image)
            + KernelAKSResolver.startOwnerVsProviderWorkerProbeRecords(
                in: image, layout: MachOLayout(image: image)
            )
    }
}

/// Exact-24C101 terminal client-callsite snapshot of both the external lock
/// owner and this CPU's aidearlyboot thread. Ten guarded instructions end in
/// BRK #0xA1E; this plan cannot complete AKS event-source registration.
public struct KernelBootJITWithAKSStartOwnerPIDProbeResolver: Sendable {
    public static let name = "kernel-boot-jit-aks-start-owner-pid-probe"
    public init() {}

    public func resolve(in image: BinaryImage) throws -> [PatchRecord] {
        try KernelBootJITWithAKSStartResolver().resolve(in: image)
            + KernelAKSResolver.startOwnerPIDProbeRecords(
                in: image, layout: MachOLayout(image: image)
            )
    }
}

/// Marker calibration on the reviewed boot-jit plan, where the immediately
/// preceding AKS start call is already NOP. This is a separate one-record
/// addition to that control plan, not a claim about live SEP behavior.
public struct KernelBootJITAKSReturnTrapControlResolver: Sendable {
    public static let name = "kernel-boot-jit-aks-return-trap-control"
    public init() {}

    public func resolve(in image: BinaryImage) throws -> [PatchRecord] {
        let marker = try KernelAKSResolver.startReturnTrapRecord(
            in: image, layout: MachOLayout(image: image)
        )
        return try KernelBootJITResolver().resolve(in: image) + [marker]
    }
}

/// Diagnostic kernel plan: retain the anti-hang AKS changes, but deliberately
/// omit SEP panic silencing, CredentialManager suppression, USB restore-mode
/// forcing, persona changes, and Sandbox relaxation. If SEP still fails, this
/// build should preserve a useful panic rather than hiding the failing check.
public struct KernelDiagnosticResolver: Sendable {
    public static let name = "kernel-diagnostic"
    public init() {}

    public func resolve(in image: BinaryImage) throws -> [PatchRecord] {
        try KernelRestoreResolver().resolve(in: image)
            + KernelAKSResolver().resolve(in: image)
    }
}
