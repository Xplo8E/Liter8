import CryptoKit
import Foundation

/// The 22 AKS patches shared by normal and diagnostic kernels.
///
/// This group prevents the dead SEP from leaving keybag initialization stuck.
/// It includes a guarded selector-7 implementation that writes a coherent
/// `noPin | beenUnlocked` state instead of returning fake success with an
/// untouched output buffer.
public struct KernelAKSResolver: Sendable {
    public static let name = "kernel-aks"
    public init() {}

    /// Keep the stock and live-SEP plans anchored to the same unique entry.
    static func externalMethodOffset(in image: BinaryImage, layout: MachOLayout) throws -> UInt64 {
        try externalMethod.uniqueMatch(in: image, layout: layout)
    }

    /// Keep this single, semantically located start-call patch available to
    /// the 24C101 SEP diagnostic plan without importing the old inline
    /// externalMethod stub. The BLRAA X8,X16 call registers the client's
    /// command gate with the provider workloop; replacing it with NOP leaves
    /// that event source unregistered and preserves surrounding instructions.
    static func startSkipRecord(in image: BinaryImage, layout: MachOLayout) throws -> PatchRecord {
        let startCall = try aksStartCall.uniqueMatch(in: image, layout: layout)
        return try wordPatch(
            id: "kernel.aks.start.sep-call",
            offset: startCall,
            replacement: ARM64.nop,
            summary: "Skip AKS command-gate registration on the provider workloop",
            evidence: ["unique relocation-masked AKS start-call body"],
            image: image
        )
    }

    /// 24C101 discriminator after the workloop's authenticated
    /// addEventSource call: force the existing bit-4 branch to its common
    /// flag-cleanup target, skipping only the conditional provider helper.
    /// The unique AKS start sequence discovers the site; the target's AND
    /// and STRH instructions guard the control-flow interpretation.
    static func startSkipConditionalHelperRecord(
        in image: BinaryImage, layout: MachOLayout
    ) throws -> PatchRecord {
        let startCall = try aksStartCall.uniqueMatch(in: image, layout: layout)
        let branchSite = startCall + 8 // BLRAA; LDRH; TBNZ W8,#4
        let original = try image.readUInt32(at: branchSite)
        guard (original & 0xFFF8_001F) == 0x3720_0008,
              let branchVA = layout.virtualAddress(forFileOffset: branchSite),
              let targetVA = ARM64.anyConditionalTarget(instruction: original, at: branchVA),
              let target = layout.fileOffset(forVirtualAddress: targetVA),
              try image.readUInt32(at: target) == 0x121A_7908, // AND W8,W8,#~0x20
              try image.readUInt32(at: target + 4) == 0x7901_E268 // STRH W8,[X19,#0xf0]
        else {
            throw PatchfinderError.invalidFixture(
                "AKS post-registration bit-4 branch has no verified cleanup target"
            )
        }
        let replacement = try KernelAKSSelector7PassthroughResolver.encodeUnconditionalBranch(
            from: branchSite,
            to: target,
            layout: layout,
            description: "AKS start post-registration branch to common flag cleanup"
        )
        return try wordPatch(
            id: "kernel.aks.start.skip-conditional-provider-helper",
            offset: branchSite,
            replacement: replacement,
            summary: "Retain AKS workloop registration but skip its conditional provider helper",
            evidence: [
                "unique relocation-masked AKS start-call sequence",
                "TBNZ W8,#4 targets verified AND/STRH common flag cleanup",
            ],
            image: image
        )
    }

    /// The fingerprint shared with 24C69 and Pro boards is insufficient for
    /// these research records. Match the complete clean n104ap raw input;
    /// its digest is an identity gate, never an offset lookup.
    private static func requireClean24C101N104AP(_ image: BinaryImage) throws {
        let digest = SHA256.hash(data: image.data)
            .map { String(format: "%02x", $0) }.joined()
        guard image.count == 68_091_904,
              digest == "4de366457c5757ce7e930137def009b6cc33b821672081187e0d721e90c446d1"
        else {
            throw PatchfinderError.invalidFixture(
                "AKS research record requires the clean 24C101 n104ap raw kernel"
            )
        }
    }

    /// The digest pins the research input; the unique instruction sequence
    /// and matching-string xref discover the site within it.
    private static func endpointWaitTimeoutArgumentOffset(
        in image: BinaryImage, layout: MachOLayout
    ) throws -> UInt64 {
        try requireClean24C101N104AP(image)
        let match = try Self.sksEndpointWait.uniqueMatch(in: image, layout: layout)
        let endpoint = try layout.uniqueLiteral("sep-endpoint,sks")
        let reference = try layout.uniqueReference(
            toFileOffset: endpoint,
            describedAs: "SKS endpoint wait matching string"
        )
        let timeoutArgument = match + 24 // ADRP; ADD; MOV; BL; CBZ; MOV; MOV X1,#-1
        guard reference.adrpOffset == match,
              try image.readUInt32(at: timeoutArgument) == 0x9280_0001
        else {
            throw PatchfinderError.invalidFixture(
                "AKS SKS endpoint wait has no verified matching-string reference"
            )
        }
        return timeoutArgument
    }

    /// Research-only causal probe for a gate-held SKS endpoint lookup. The
    /// lazy provider+0x160 path calls a service-wait wrapper for
    /// "sep-endpoint,sks" with timeout -1 before the provider action releases
    /// its workloop gate. A zero timeout bounds that lookup. The device test
    /// returned from AKS start but repeatedly lacked the endpoint and later
    /// panicked, so this is not a usable SEP fix.
    static func endpointWaitPollRecord(
        in image: BinaryImage, layout: MachOLayout
    ) throws -> PatchRecord {
        let timeoutArgument = try endpointWaitTimeoutArgumentOffset(in: image, layout: layout)
        return try wordPatch(
            id: "kernel.aks.sks-endpoint.wait-poll",
            offset: timeoutArgument,
            replacement: 0xD280_0001, // MOV X1,#0
            summary: "Poll for the SKS endpoint instead of waiting indefinitely under the provider gate",
            evidence: [
                "clean 24C101 n104ap raw-kernel SHA-256, unique endpoint wait body, and matching-string xref",
                "provider gate action -> lazy endpoint lookup -> unlimited service wait",
            ],
            image: image
        )
    }

    /// Terminal marker immediately before the same lazy service wait. If
    /// reached in a stock-start boot, its panic backtrace identifies the
    /// thread and callers that would pass X1=-1 to the wait wrapper. The
    /// original argument is deliberately never consumed in this experiment.
    static func endpointWaitEntryTrapRecord(
        in image: BinaryImage, layout: MachOLayout
    ) throws -> PatchRecord {
        let timeoutArgument = try endpointWaitTimeoutArgumentOffset(in: image, layout: layout)
        // BRK #0xA20 = 0xd4200000 | (0x0a20 << 5) = 0xd4214400.
        // This replaces one aligned MOV and terminates before its BL. It
        // changes no branch, PAC landing pad, or other call-site ABI.
        return try wordPatch(
            id: "kernel.aks.sks-endpoint.wait-entry.brk-a20",
            offset: timeoutArgument,
            replacement: 0xD421_4400,
            summary: "Trap before the SKS endpoint service wait to capture its caller stack",
            evidence: [
                "clean 24C101 n104ap raw-kernel SHA-256, unique endpoint wait body, and matching-string xref",
                "MOV X1,#-1 immediately before BL service wait",
            ],
            image: image
        )
    }

    /// Terminal probe after AppleSEPDiscovery validates a nonnull message,
    /// its workloop gate, message type 0xfd, and opcode 0. W8 then holds the
    /// endpoint ID and W9 its four-byte name. One boot can directly establish
    /// whether a name advertisement reaches the AP and identify the first
    /// name; it cannot by itself rule out later SKS advertisements.
    static func discoveryNameAdvertisementTrapRecord(
        in image: BinaryImage, layout: MachOLayout
    ) throws -> PatchRecord {
        try requireClean24C101N104AP(image)
        let nameLoad = try discoveryNameAdvertisement.uniqueMatch(in: image, layout: layout)
        let trap = nameLoad + 36 // type/opcode guards; ID load; name load; ADD X11,X19,#0xa9
        guard try image.readUInt32(at: trap - 8) == 0x3940_0E88, // LDRB W8,[X20,#3]
              try image.readUInt32(at: trap - 4) == 0xB940_0689, // LDR W9,[X20,#4]
              try image.readUInt32(at: trap) == 0x9102_A66B // ADD X11,X19,#0xa9
        else {
            throw PatchfinderError.invalidFixture(
                "SEP discovery name advertisement has no verified ID/name loads"
            )
        }
        return try wordPatch(
            id: "kernel.sep.discovery.name-advertisement.brk-a21",
            offset: trap,
            replacement: 0xD421_4420, // BRK #0xA21
            summary: "Capture the first SEP endpoint name advertisement in W8/W9",
            evidence: [
                "clean 24C101 n104ap raw-kernel SHA-256 and unique executable 0xfd opcode-0 decoder",
                "message ID in W8 and four-byte endpoint name in W9 immediately before the trap",
            ],
            image: image
        )
    }

    /// Terminal mailbox-routing probe after the A21 boot reached the SEP
    /// panic without a Discovery name advertisement. A22 catches the
    /// 0xff/0xff word that would set manager+0xdc to mode 4; A23 catches a
    /// 0xfd word selected for Discovery while mode is not 4. In either case,
    /// the first instruction copies the complete mailbox word from
    /// [SP+0x28] to X0 for the panic register dump, then BRK terminates
    /// before the original store or endpoint enqueue. The ordinary 0xff/0x6a
    /// IMG4 acceptance message reaches neither trap.
    static func mailboxRoutingTrapRecords(
        in image: BinaryImage, layout: MachOLayout
    ) throws -> [PatchRecord] {
        try requireClean24C101N104AP(image)
        let route = try sepMailboxRoute.uniqueMatch(in: image, layout: layout)
        let modeCapture = route + 32 // MOV W8,#4
        let modeTrap = route + 36 // STR W8,[X19,#0xdc]
        let discoveryCapture = route + 88 // LDR X0,[X19,#0xf0]
        let discoveryTrap = route + 92 // CBNZ X0,enqueue
        guard let branchVA = layout.virtualAddress(forFileOffset: route + 4),
              let targetVA = ARM64.anyConditionalTarget(
                  instruction: try image.readUInt32(at: route + 4), at: branchVA
              ),
              layout.fileOffset(forVirtualAddress: targetVA) == discoveryCapture,
              layout.executableFileRanges.contains(where: { $0.contains(discoveryTrap) }),
              try image.readUInt32(at: modeCapture) == 0x5280_0088,
              try image.readUInt32(at: modeTrap) == 0xB900_DE68,
              try image.readUInt32(at: discoveryCapture) == 0xF940_7A60,
              try image.readUInt32(at: discoveryTrap) == 0xB5FF_FE80
        else {
            throw PatchfinderError.invalidFixture(
                "SEP mailbox route lacks verified mode-4 and Discovery branch sites"
            )
        }
        let captureWord: UInt32 = 0xF940_17E0 // LDR X0,[SP,#0x28]
        return try [
            wordPatch(
                id: "kernel.sep.mailbox.mode-four.capture-word",
                offset: modeCapture,
                replacement: captureWord,
                summary: "Copy the mode-4 transition mailbox word to X0",
                evidence: ["clean 24C101 n104ap raw SHA-256 and unique 0xfd/0xff mailbox dispatcher"],
                image: image
            ),
            wordPatch(
                id: "kernel.sep.mailbox.mode-four.brk-a22",
                offset: modeTrap,
                replacement: 0xD421_4440, // BRK #0xA22
                summary: "Trap before a 0xff/0xff word switches manager routing to mode 4",
                evidence: ["0xff endpoint and opcode checks immediately precede the mode-4 store"],
                image: image
            ),
            wordPatch(
                id: "kernel.sep.mailbox.discovery-route.capture-word",
                offset: discoveryCapture,
                replacement: captureWord,
                summary: "Copy the first normally routed 0xfd mailbox word to X0",
                evidence: ["verified B.EQ from the 0xfd comparison to the Discovery branch"],
                image: image
            ),
            wordPatch(
                id: "kernel.sep.mailbox.discovery-route.brk-a23",
                offset: discoveryTrap,
                replacement: 0xD421_4460, // BRK #0xA23
                summary: "Trap before enqueueing the first normally routed 0xfd word",
                evidence: ["mode-4 diversion precedes this branch; ordinary Booter words do not reach it"],
                image: image
            ),
        ]
    }

    /// Terminal entry marker at the authenticated workloop addEventSource
    /// call. BRK #0xA14 proves this call site is reached, before the indirect
    /// call can run. It intentionally prevents registration in this one boot;
    /// it does not identify a wait inside addEventSource by itself.
    static func startEntryTrapRecord(
        in image: BinaryImage, layout: MachOLayout
    ) throws -> PatchRecord {
        try requireClean24C101N104AP(image)
        let startCall = try aksStartCall.uniqueMatch(in: image, layout: layout)
        guard try image.readUInt32(at: startCall) == 0xD73F_0910, // BLRAA X8,X16
              try image.readUInt32(at: startCall + 4) == 0x7941_E268, // LDRH W8,[X19,#0xf0]
              layout.executableFileRanges.contains(where: { $0.contains(startCall) })
        else {
            throw PatchfinderError.invalidFixture(
                "AKS start entry trap has no verified addEventSource call"
            )
        }

        // BRK #0xA14: 0xd4200000 | (0x0a14 << 5) = 0xd4214280.
        // One aligned instruction; no branch/cave/PAC landing-pad change.
        // This trap is terminal and therefore does not return through RETAB.
        return try wordPatch(
            id: "kernel.aks.start.at-add-event-source.brk-a14",
            offset: startCall,
            replacement: 0xD421_4280,
            summary: "Trap when AKS start reaches workloop addEventSource",
            evidence: [
                "clean 24C101 n104ap raw SHA-256 and size",
                "unique relocation-masked AKS start-call sequence",
                "exact BLRAA X8,X16 before post-call LDRH",
            ],
            image: image
        )
    }

    /// One-instruction lock preflight for the calibrated post-call BRK plan.
    /// At this site X0 is the provider IOWorkLoop. Its tryCloseGate returns
    /// W0=0 on a contended recursive lock, W0=1 on acquisition or recursion.
    /// The unchanged BRK #0xA13 at the next instruction prints X0 in the
    /// panic register dump. This terminal diagnostic does not register the
    /// client's event source; successful acquisition stays held until panic.
    static func startLockProbeRecord(
        in image: BinaryImage, layout: MachOLayout
    ) throws -> PatchRecord {
        try requireClean24C101N104AP(image)
        let startCall = try aksStartCall.uniqueMatch(in: image, layout: layout)
        let tryCloseGate = try workloopTryCloseGate.uniqueMatch(in: image, layout: layout)
        guard try image.readUInt32(at: startCall) == 0xD73F_0910,
              try image.readUInt32(at: startCall + 4) == 0x7941_E268,
              layout.executableFileRanges.contains(where: { $0.contains(startCall) }),
              layout.executableFileRanges.contains(where: { $0.contains(tryCloseGate) }),
              let callVA = layout.virtualAddress(forFileOffset: startCall),
              let targetVA = layout.virtualAddress(forFileOffset: tryCloseGate),
              let call = ARM64.encodeDirectBranch(
                  link: true, instructionOffset: callVA, target: targetVA
              )
        else {
            throw PatchfinderError.invalidFixture(
                "AKS start lock probe lacks a reachable IOWorkLoop tryCloseGate"
            )
        }

        // BL imm26 has a signed +/-128 MiB range; the checked encoder uses
        // the measured VAs. A direct call needs no BTI landing pad or PAC
        // discriminator. tryCloseGate uses RET, and its return lands on the
        // retained post-call BRK, before stock start can consume W0.
        return try wordPatch(
            id: "kernel.aks.start.try-close-gate-before-add",
            offset: startCall,
            replacement: call,
            summary: "Probe AKS workloop lock at client addEventSource call",
            evidence: [
                "clean 24C101 n104ap raw SHA-256 and size",
                "unique relocation-masked client start-call sequence",
                "unique tryCloseGate lock-owner/CASA/0-or-1-return sequence",
                "checked direct BL from client call to file-backed tryCloseGate",
            ],
            image: image
        )
    }

    /// Terminal client-only snapshot of the same workloop lock that the
    /// nonblocking probe found contended. At this call site X0 is the provider
    /// IOWorkLoop. Panic saved-state registers are X8=lock, X0=lock owner,
    /// X1=the current thread (TPIDR_EL1). No client gate is registered.
    static func startLockOwnerProbeRecords(
        in image: BinaryImage, layout: MachOLayout
    ) throws -> [PatchRecord] {
        try requireClean24C101N104AP(image)
        let startCall = try aksStartCall.uniqueMatch(in: image, layout: layout)
        let originals: [UInt32] = [
            0xD73F_0910, // BLRAA X8,X16: addEventSource(client gate)
            0x7941_E268, // LDRH W8,[X19,#0xf0]
            0x3720_0108, // TBNZ W8,#4,+0x20
            0xF940_6E60, // LDR X0,[X19,#0xd8]
        ]
        guard layout.executableFileRanges.contains(where: {
            $0.contains(startCall) && $0.contains(startCall + 12)
        }),
              try originals.enumerated().allSatisfy({ index, original in
                  try image.readUInt32(at: startCall + UInt64(index * 4)) == original
              })
        else {
            throw PatchfinderError.invalidFixture(
                "AKS lock-owner probe has no intact client start call sequence"
            )
        }

        // All four instructions replace file-backed code already executed by
        // client start; no cave, indirect branch, PAC landing pad or branch
        // range is involved. LDR X8,[X0,#0x10] matches closeGate's lock
        // layout; LDR X0,[X8,#0x18] matches its owner check. The BRK is
        // terminal, so clobbering volatile registers cannot affect a return.
        let replacements: [(String, UInt32)] = [
            ("load-lock", 0xF940_0808),    // LDR X8,[X0,#0x10]
            ("load-owner", 0xF940_0D00),   // LDR X0,[X8,#0x18]
            ("read-thread", 0xD538_D081),  // MRS X1,TPIDR_EL1
            ("brk-a19", 0xD421_4320),      // BRK #0xA19
        ]
        return try replacements.enumerated().map { index, item in
            try wordPatch(
                id: "kernel.aks.start.lock-owner-probe.\(item.0)",
                offset: startCall + UInt64(index * 4),
                replacement: item.1,
                summary: "Capture AKS workloop lock owner at client registration",
                evidence: [
                    "clean 24C101 n104ap raw SHA-256 and size",
                    "unique relocation-masked client start-call sequence",
                    "exact four-word preimage and executable span",
                    "closeGate/tryCloseGate use workloop+0x10 lock and lock+0x18 owner",
                ],
                image: image
            )
        }
    }

    /// Terminal comparison at the same client addEventSource call. X0 is the
    /// provider IOWorkLoop; its +0x10 lock contains owner thread_t at +0x18,
    /// while workloop+0x30 contains the worker thread_t. The latter field is
    /// populated by the workloop thread-create helper and independently read
    /// by the workloop's current-thread check. BRK #0xA1C captures X8=owner,
    /// X1=worker, X0=workloop. This does not execute client registration or
    /// return to the stock path, and identifies neither callback nor wait.
    static func startOwnerVsWorkerProbeRecords(
        in image: BinaryImage, layout: MachOLayout
    ) throws -> [PatchRecord] {
        try requireClean24C101N104AP(image)
        let startCall = try aksStartCall.uniqueMatch(in: image, layout: layout)
        let originals: [UInt32] = [
            0xD73F_0910, // BLRAA X8,X16: addEventSource(client gate)
            0x7941_E268, // LDRH W8,[X19,#0xf0]
            0x3720_0108, // TBNZ W8,#4,+0x20
            0xF940_6E60, // LDR X0,[X19,#0xd8]
        ]
        guard layout.executableFileRanges.contains(where: {
            $0.contains(startCall) && $0.contains(startCall + 12)
        }),
              try originals.enumerated().allSatisfy({ index, original in
                  try image.readUInt32(at: startCall + UInt64(index * 4)) == original
              })
        else {
            throw PatchfinderError.invalidFixture(
                "AKS owner-versus-worker probe has no intact client start call sequence"
            )
        }

        // Four aligned, file-backed instructions. The terminal BRK means
        // volatile X1/X8 need no restoration. No cave, branch range or PAC
        // landing pad is involved. BRK #0xA1C is 0xD4200000 | (0xA1C << 5).
        let replacements: [(String, UInt32)] = [
            ("load-lock", 0xF940_0808),  // LDR X8,[X0,#0x10]
            ("load-owner", 0xF940_0D08), // LDR X8,[X8,#0x18]
            ("load-worker", 0xF940_1801), // LDR X1,[X0,#0x30]
            ("brk-a1c", 0xD421_4380),    // BRK #0xA1C
        ]
        return try replacements.enumerated().map { index, item in
            try wordPatch(
                id: "kernel.aks.start.owner-vs-worker-probe.\(item.0)",
                offset: startCall + UInt64(index * 4),
                replacement: item.1,
                summary: "Compare AKS workloop lock owner with its worker thread",
                evidence: [
                    "clean 24C101 n104ap raw SHA-256 and size",
                    "unique relocation-masked client start-call sequence",
                    "exact four-word preimage and executable span",
                    "workloop+0x10 lock owner at +0x18; worker thread_t at workloop+0x30",
                ],
                image: image
            )
        }
    }

    /// Terminal comparison of the gate owner with the provider's separate
    /// queue-drain thread. At this client call X0 is the provider workloop and
    /// X19 is the client; client+0xd8 is the retained provider. The provider
    /// passes &provider+0x1a8 as the thread output to the verified thread
    /// creation helper. BRK #0xA1D captures X8=owner, X1=provider worker,
    /// X0=workloop. Equality identifies a thread, not command type 5: type 1
    /// also reaches the provider gate's run-action path. This probe does not
    /// execute client registration or return to stock control flow.
    static func startOwnerVsProviderWorkerProbeRecords(
        in image: BinaryImage, layout: MachOLayout
    ) throws -> [PatchRecord] {
        try requireClean24C101N104AP(image)
        let startCall = try aksStartCall.uniqueMatch(in: image, layout: layout)
        let originals: [UInt32] = [
            0xD73F_0910, // BLRAA X8,X16: addEventSource(client gate)
            0x7941_E268, // LDRH W8,[X19,#0xf0]
            0x3720_0108, // TBNZ W8,#4,+0x20
            0xF940_6E60, // LDR X0,[X19,#0xd8]
            0xB400_00C0, // CBZ X0,+0x18: stock null-provider branch
        ]
        guard layout.executableFileRanges.contains(where: {
            $0.contains(startCall) && $0.contains(startCall + 16)
        }),
              try originals.enumerated().allSatisfy({ index, original in
                  try image.readUInt32(at: startCall + UInt64(index * 4)) == original
              })
        else {
            throw PatchfinderError.invalidFixture(
                "AKS owner-versus-provider-worker probe has no intact client start sequence"
            )
        }

        // Five aligned file-backed instructions. X8 follows workloop+0x10
        // to lock+0x18; X1 follows client+0xd8 to provider+0x1a8. The
        // terminal BRK needs no volatile-register restoration. There is no
        // cave, new branch, PAC target, or return. BRK #0xA1D is
        // 0xD4200000 | (0xA1D << 5).
        let replacements: [(String, UInt32)] = [
            ("load-lock", 0xF940_0808),       // LDR X8,[X0,#0x10]
            ("load-owner", 0xF940_0D08),      // LDR X8,[X8,#0x18]
            ("load-provider", 0xF940_6E61),   // LDR X1,[X19,#0xd8]
            ("load-worker", 0xF940_D421),     // LDR X1,[X1,#0x1a8]
            ("brk-a1d", 0xD421_43A0),         // BRK #0xA1D
        ]
        return try replacements.enumerated().map { index, item in
            try wordPatch(
                id: "kernel.aks.start.owner-vs-provider-worker-probe.\(item.0)",
                offset: startCall + UInt64(index * 4),
                replacement: item.1,
                summary: "Compare AKS gate owner with provider queue thread",
                evidence: [
                    "clean 24C101 n104ap raw SHA-256 and size",
                    "unique relocation-masked client start-call sequence",
                    "exact five-word preimage and executable span",
                    "provider start stores a separate thread_t at provider+0x1a8",
                    "client+0xd8 retains the provider at this workloop call",
                ],
                image: image
            )
        }
    }

    /// Exact-24C101 terminal owner/PID snapshot at the client registration
    /// call. The same panic captures the current aidearlyboot thread for a
    /// same-boot check of the thread_ro -> proc -> PID field chain. This reads
    /// the owner before addEventSource; it neither registers the client gate
    /// nor identifies the owner's executing stack. The owner can change on
    /// another CPU between the lock read and its thread_ro dereference.
    static func startOwnerPIDProbeRecords(
        in image: BinaryImage, layout: MachOLayout
    ) throws -> [PatchRecord] {
        try requireClean24C101N104AP(image)
        let startCall = try aksStartCall.uniqueMatch(in: image, layout: layout)
        let originals: [UInt32] = [
            0xD73F_0910, // BLRAA X8,X16: addEventSource(client gate)
            0x7941_E268, // LDRH W8,[X19,#0xf0]
            0x3720_0108, // TBNZ W8,#4 to stock cleanup at startCall+0x28
            0xF940_6E60, // LDR X0,[X19,#0xd8]
            0xB400_00C0, // CBZ X0 to stock cleanup at startCall+0x28
            0x97FF_D405, // BL provider helper
            0x7941_E268, // LDRH W8,[X19,#0xf0]
            0x321C_0109, // ORR W9,W8,#0x10
            0x7100_001F, // CMP W0,#0
            0x1A88_1128, // CSEL W8,W9,W8,NE
        ]
        guard layout.executableFileRanges.contains(where: {
            $0.contains(startCall) && $0.contains(startCall + 36)
        }),
              try originals.enumerated().allSatisfy({ index, original in
                  try image.readUInt32(at: startCall + UInt64(index * 4)) == original
              })
        else {
            throw PatchfinderError.invalidFixture(
                "AKS owner/PID probe has no intact ten-word executable client start sequence"
            )
        }

        // llvm-mc arm64e encodings. Every LDR uses an aligned positive scaled
        // immediate, so no relocation, branch range or code cave is involved.
        // X0 is the provider workloop at the replaced BLRAA. X8 saves its
        // lock owner; X9/W1 save owner proc/raw PID. TPIDR_EL1 gives this CPU's
        // current thread, whose proc/raw PID end in X11/W0. BRK #0xA1E is
        // terminal, so clobbering the call's X0/X1 and volatile X8-X11 is
        // intentional. The stock branch join at startCall+0x28 is untouched.
        // proc_getpid special-cases kernproc as PID 0; W1 is only its raw
        // +0x60 field until the owner proc is identified independently.
        let replacements: [(String, UInt32)] = [
            ("load-lock", 0xF940_0808),         // LDR X8,[X0,#0x10]
            ("load-owner", 0xF940_0D08),        // LDR X8,[X8,#0x18]
            ("owner-thread-ro", 0xF942_0509),   // LDR X9,[X8,#0x408]
            ("owner-proc", 0xF940_0D29),        // LDR X9,[X9,#0x18]
            ("owner-raw-pid", 0xB940_6121),     // LDR W1,[X9,#0x60]
            ("current-thread", 0xD538_D08A),   // MRS X10,TPIDR_EL1
            ("current-thread-ro", 0xF942_054B), // LDR X11,[X10,#0x408]
            ("current-proc", 0xF940_0D6B),      // LDR X11,[X11,#0x18]
            ("current-pid", 0xB940_6160),       // LDR W0,[X11,#0x60]
            ("brk-a1e", 0xD421_43C0),          // BRK #0xA1E
        ]
        return try replacements.enumerated().map { index, item in
            try wordPatch(
                id: "kernel.aks.start.owner-pid-probe.\(item.0)",
                offset: startCall + UInt64(index * 4),
                replacement: item.1,
                summary: "Capture AKS gate owner and current process IDs at client registration",
                evidence: [
                    "clean 24C101 n104ap raw SHA-256 and size",
                    "unique relocation-masked client start-call sequence",
                    "exact ten-word preimage in one executable method span",
                    "workloop+0x10 lock and lock+0x18 owner",
                    "24C101 thread+0x408 thread_ro, thread_ro+0x18 proc, proc+0x60 raw PID",
                ],
                image: image
            )
        }
    }

    /// An exact-24C101/n104ap *terminal* reachability marker, one instruction
    /// after the authenticated IOWorkLoop::addEventSource call. BRK #0xA13
    /// raises a synchronous kernel breakpoint exception only if that call
    /// returns. It does not log or prove that the event source registered;
    /// whether a panic reaches UART must be calibrated separately.
    ///
    /// The XNU fingerprint also covers 24C69 and Pro boards, so this research
    /// patch pins the complete clean n104ap raw image. The digest is an input
    /// identity guard, never an offset lookup: the unique AKS body discovers
    /// the site, and the exact LDRH preimage is checked before patching.
    static func startReturnTrapRecord(
        in image: BinaryImage, layout: MachOLayout
    ) throws -> PatchRecord {
        try requireClean24C101N104AP(image)

        let startCall = try aksStartCall.uniqueMatch(in: image, layout: layout)
        let returnSite = startCall + 4 // BLRAA X8,X16; LDRH W8,[X19,#0xf0]
        guard try image.readUInt32(at: startCall) == 0xD73F_0910,
              try image.readUInt32(at: returnSite) == 0x7941_E268,
              layout.executableFileRanges.contains(where: { $0.contains(returnSite) })
        else {
            throw PatchfinderError.invalidFixture(
                "AKS start return trap has no verified post-addEventSource LDRH"
            )
        }

        // BRK #0xA13: 0xd4200000 | (0x0a13 << 5) = 0xd4214260.
        // One aligned four-byte instruction; no branch range, code cave, PAC
        // landing pad or calling-convention change. Execution must stop here.
        return try wordPatch(
            id: "kernel.aks.start.post-add-event-source.brk-a13",
            offset: returnSite,
            replacement: 0xD421_4260,
            summary: "Trap if AKS workloop addEventSource returns",
            evidence: [
                "clean 24C101 n104ap raw SHA-256 and size",
                "unique relocation-masked AKS start-call sequence",
                "exact LDRH W8,[X19,#0xf0] immediately after BLRAA",
            ],
            image: image
        )
    }

    public func resolve(in image: BinaryImage) throws -> [PatchRecord] {
        let layout = try MachOLayout(image: image)
        let externalMethod = try Self.externalMethodOffset(in: image, layout: layout)
        let logCall = try Self.externalMethodLog.uniqueMatch(in: image, layout: layout)

        var patches: [PatchRecord] = [
            try Self.startSkipRecord(in: image, layout: layout),
        ]

        // Keep the PACIBSP entry at +0 intact. Indirect virtual dispatch may
        // land there, and both exit paths below use RETAB, so replacing the
        // signing instruction would break the return-address pairing.
        let shimWords: [(UInt32, String)] = [
            (0x7100_1C3F, "CMP W1,#7 - recognize selector 7"),
            (0x5400_01C1, "B.NE success - other selectors keep the existing success path"),
            (0xB400_01E2, "CBZ X2,badArgument - reject a null arguments pointer"),
            (0xF940_1048, "LDR X8,[X2,#0x20] - load scalarInput"),
            (0xB400_01A8, "CBZ X8,badArgument - reject a null scalarInput"),
            (0xB940_2848, "LDR W8,[X2,#0x28] - load scalarInputCount"),
            (0x7100_051F, "CMP W8,#1 - require one scalar input"),
            (0x5400_0141, "B.NE badArgument - reject an input-count mismatch"),
            (0xF940_2449, "LDR X9,[X2,#0x48] - load scalarOutput"),
            (0xB400_0109, "CBZ X9,badArgument - reject a null scalarOutput"),
            (0xB940_5048, "LDR W8,[X2,#0x50] - load scalarOutputCount"),
            (0x7100_051F, "CMP W8,#1 - require one scalar output"),
            (0x5400_00A1, "B.NE badArgument - reject an output-count mismatch"),
            (0xD280_00C8, "MOV X8,#6 - synthesize noPin plus beenUnlocked"),
            (0xF900_0128, "STR X8,[X9] - write the synthesized scalar output"),
            (0xD280_0000, "MOV X0,#0 - return KERN_SUCCESS"),
            (0xD65F_0FFF, "RETAB - authenticated return from the success path"),
            (0x5280_5840, "MOV W0,#0x2c2 - low half of kIOReturnBadArgument"),
            (0x72BC_0000, "MOVK W0,#0xe000,LSL#16 - finish kIOReturnBadArgument"),
            (0xD65F_0FFF, "RETAB - authenticated return from the rejection path"),
        ]
        for (index, item) in shimWords.enumerated() {
            patches.append(try wordPatch(
                id: "kernel.aks.external-method.selector7.\(index)",
                offset: externalMethod + 4 + UInt64(index * 4),
                replacement: item.0,
                summary: "Selector-7 shim: \(item.1)",
                evidence: [
                    "unique relocation-masked AKSUserClient::externalMethod prologue",
                    "IOExternalMethodArguments LP64 offsets validated by the native selector-7 path",
                    "entry PACIBSP is deliberately preserved",
                ],
                image: image
            ))
        }
        patches.append(try wordPatch(
            id: "kernel.aks.external-method.log-call",
            offset: logCall,
            replacement: ARM64.nop,
            summary: "Silence the now-unreachable externalMethod IOLog call",
            evidence: ["unique relocation-masked IOLog call sequence in the AKS external method"],
            image: image
        ))
        return patches
    }
}

/// Ten additional SEP failure-silencing records used by the normal-boot plan.
/// Diagnostic kernels intentionally omit these so an unhandled SEP failure can
/// still panic and leave a useful crash report.
public struct KernelSEPSilenceResolver: Sendable {
    public static let name = "kernel-sep-silence"
    public init() {}

    public func resolve(in image: BinaryImage) throws -> [PatchRecord] {
        let layout = try MachOLayout(image: image)
        let panicCheck = try KernelAKSResolver.sepPanicCheck.uniqueMatch(in: image, layout: layout)
        let didTimeout = try KernelAKSResolver.didTimeout.uniqueMatch(in: image, layout: layout)
        let powerNotification = try powerChangeNotification(in: image, layout: layout)
        let setPowerA = try KernelAKSResolver.setPowerA.uniqueMatch(in: image, layout: layout)
        let notifyActive = try KernelAKSResolver.notifyActive.uniqueMatch(in: image, layout: layout)
        let setPowerB = try KernelAKSResolver.setPowerB.uniqueMatch(in: image, layout: layout)
        let reseed = try KernelAKSResolver.prngReseed.uniqueMatch(in: image, layout: layout)

        var patches: [PatchRecord] = []
        for (id, start, summary) in [
            ("panic-check", panicCheck, "Return success from sepPanicCheck"),
            ("did-timeout", didTimeout, "Report that the SEP command did not time out"),
            ("power-notification", powerNotification, "Return success from the paging-off notification handler"),
        ] {
            patches.append(try wordPatch(
                id: "kernel.sep.\(id).result",
                offset: start,
                replacement: ARM64.movX0Zero,
                summary: summary,
                evidence: ["semantic SEP function entry resolved without a target offset"],
                image: image
            ))
            patches.append(try wordPatch(
                id: "kernel.sep.\(id).return",
                offset: start + 4,
                replacement: ARM64.ret,
                summary: "Return the forced SEP result",
                evidence: ["paired entry-point stub"],
                image: image
            ))
        }
        for (id, offset, summary) in [
            ("set-power-a", setPowerA, "Do not enter the first setPowerState SEP failure path"),
            ("notify-active", notifyActive, "Do not enter the notifyOSActiveGated SEP failure path"),
            ("set-power-b", setPowerB, "Do not enter the second setPowerState SEP failure path"),
            ("prng-reseed", reseed, "Do not enter the PRNG reseed failure path"),
        ] {
            patches.append(try wordPatch(
                id: "kernel.sep.\(id)",
                offset: offset,
                replacement: ARM64.nop,
                summary: summary,
                evidence: ["unique relocation-masked local failure-path sequence"],
                image: image
            ))
        }
        return patches
    }

    /// This function changed its stack frame between beta 2 and beta 4, so a
    /// masked signature correctly refuses it. Its diagnostic literal is a much
    /// stronger anchor and has exactly one executable reference.
    private func powerChangeNotification(in image: BinaryImage, layout: MachOLayout) throws -> UInt64 {
        let phrase = "AppleSEPManager: Received Paging off notification"
        let reference = try layout.uniqueReference(
            toFileOffset: try layout.uniqueLiteral(phrase, nulTerminated: false),
            describedAs: "SEP paging-off diagnostic xref"
        )
        guard let range = layout.executableFileRanges.first(where: { $0.contains(reference.adrpOffset) }) else {
            throw PatchfinderError.noCandidate("SEP paging-off executable range")
        }
        let floor = max(range.lowerBound, reference.adrpOffset - min(0x4000, reference.adrpOffset - range.lowerBound))
        var cursor = reference.adrpOffset & ~UInt64(3)
        while cursor >= floor + 4 {
            if try image.readUInt32(at: cursor) == 0xD503_237F { return cursor } // PACIBSP
            cursor -= 4
        }
        throw PatchfinderError.noCandidate("SEP paging-off containing function")
    }
}

/// Complete 32-record normal-boot SEP plan.
public struct KernelSEPResolver: Sendable {
    public static let name = "kernel-sep"
    public init() {}

    public func resolve(in image: BinaryImage) throws -> [PatchRecord] {
        try KernelAKSResolver().resolve(in: image)
            + KernelSEPSilenceResolver().resolve(in: image)
    }
}

// MARK: - Relocation-masked semantic patterns

private extension KernelAKSResolver {
    // Each value array below is a reference ARM64 instruction sequence. Branch
    // destinations and other build-dependent fields are cleared by the paired
    // mask array: a 1 bit must match, while a 0 bit is deliberately ignored.
    // Therefore the mask words are bitfields, not executable opcodes.

    // ADRP/ADD X0 -> "sep-endpoint,sks"; MOV X1,#0; BL matcher factory;
    // CBZ X0; MOV X19,X0; MOV X1,#-1; BL service wait; CBZ X0.
    // Only the ADRP page and branch displacements vary. The xref check above
    // ties the unique executable body to the exact matching string.
    static let sksEndpointWait = MaskedInstructionPattern(
        name: "AKS SKS endpoint matching and unlimited wait",
        referenceWords: [
            0xD0FF2A80, 0x91002400, 0xD2800001,
            0x940023E5, 0xB4001C20, 0xAA0003F3,
            0x92800001, 0x940023F9, 0xB4001900,
        ]
    )

    // AppleSEPDiscovery callback: type 0xfd, opcode 0, then load endpoint ID
    // and four-byte name. The conditional branch displacements are masked by
    // referenceWords. The exact clean-kernel digest and full local sequence
    // guard the terminal marker at the following ADD instruction.
    static let discoveryNameAdvertisement = MaskedInstructionPattern(
        name: "SEP discovery endpoint name advertisement",
        referenceWords: [
            0x3940_0288, 0x7103_F51F, 0x5400_1401,
            0x3940_0A88, 0x7100_051F, 0x5400_06A0,
            0x3500_09E8, 0x3940_0E88, 0xB940_0689,
            0x9102_A66B,
        ]
    )

    // AppleSEPManager receive dispatcher: endpoint-byte comparisons, normal
    // 0xfd branch, 0xff/0xff mode-4 switch. The 0xfd B.EQ target is verified
    // against the exact Discovery load outside this window above.
    static let sepMailboxRoute = MaskedInstructionPattern(
        name: "SEP manager mailbox Discovery and mode-4 routing",
        referenceWords: [
            0x7103_F41F, 0x5400_02A0, 0x7103_FC1F,
            0x5400_06E1, 0xF940_7660, 0x3940_ABE8,
            0x7103_FD1F, 0x5400_0061, 0x5280_0088,
            0xB900_DE68,
        ]
    )

    // PACIBSP; save X20/X19 and FP/LR; establish FP; MOV X19,X0;
    // LDR X0,[X0,#0x108]; CBZ X0,<target>; BL <target>; CBNZ W0,<target>;
    // restore FP/LR and X20/X19; RETAB.
    static let sepPanicCheck = pattern(
        "sepPanicCheck",
        [0xD503237F, 0xA9BE4FF4, 0xA9017BFD, 0x910043FD, 0xAA0003F3, 0xF9408400, 0xB4000000, 0x94000000, 0x35000000, 0xA9417BFD, 0xA8C24FF4, 0xD65F0FFF],
        [0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFF00001F, 0xFC000000, 0xFF00001F, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF]
    )

    // PACIBSP; allocate 0x30-byte frame; save X20/X19 and FP/LR;
    // establish FP; MOV X8,X0; LDR W9,[X8,#0xdc]!; SUB W10,W9,#7.
    static let didTimeout = pattern(
        "AppleSEPManager::_didTimeout",
        [0xD503237F, 0xD100C3FF, 0xA9014FF4, 0xA9027BFD, 0x910083FD, 0xAA0003E8, 0xB84DCD09, 0x51001D2A],
        Array(repeating: 0xFFFF_FFFF, count: 8)
    )

    // BLRAA X8,X16; LDRH W8,[X19,#0xf0]; TBNZ W8,#4,<target>;
    // LDR X0,[X19,#0xd8]; CBZ X0,<target>; BL <target>;
    // LDRH W8,[X19,#0xf0]; ORR W9,W8,#0x10.
    static let aksStartCall = pattern(
        "AKSUserClient::start SEP call",
        [0xD73F0910, 0x7941E268, 0x37200008, 0xF9406E60, 0xB4000000, 0x94000000, 0x7941E268, 0x321C0109],
        [0xFFFFFFFF, 0xFFFFFFFF, 0xFFF8001F, 0xFFFFFFFF, 0xFF00001F, 0xFC000000, 0xFFFFFFFF, 0xFFFFFFFF]
    )

    // IOWorkLoop::tryCloseGate: lock at workloop+0x10, recursive owner check
    // against TPIDR_EL1, nonblocking CASA on lock+8, W0=0 if contended and
    // W0=1 if acquired/recursive. Both return paths use plain RET. Exact
    // 24C101 body is additionally pinned by the complete raw-image digest.
    static let workloopTryCloseGate = pattern(
        "IOWorkLoop::tryCloseGate nonblocking recursive lock",
        [
            0xF9400808, 0xF9400D0A, 0xD538D089, 0xEB09015F,
            0x54000160, 0x5280000A, 0x52800000, 0xB944D92B,
            0x9100210C, 0x88EA7D8B, 0x3500008A, 0xF9000D09,
            0x52800020, 0xB9002100, 0xD65F03C0, 0xB9402109,
            0x11000529, 0xB9002109, 0x52800020, 0xD65F03C0,
        ],
        Array(repeating: 0xFFFF_FFFF, count: 20)
    )

    // PACIBSP; allocate 0x1a0-byte frame; save X28..X19 and FP/LR;
    // establish FP; MOV X21,X2; MOV X20,X1; MOV X22,X0.
    static let externalMethod = pattern(
        "AKSUserClient::externalMethod",
        [0xD503237F, 0xD10683FF, 0xA9146FFC, 0xA91567FA, 0xA9165FF8, 0xA91757F6, 0xA9184FF4, 0xA9197BFD, 0x910643FD, 0xAA0203F5, 0xAA0103F4, 0xAA0003F6],
        Array(repeating: 0xFFFF_FFFF, count: 12)
    )

    // BL <target>; LDR W8,[X25]; TST W8,#0xfffffff7; B.EQ <target>;
    // BL <target>; SXTW X3,W0; MOV X8,X21; SXTW X4,W8.
    static let externalMethodLog = pattern(
        "AKSUserClient::externalMethod IOLog call",
        [0x94000000, 0xB9400328, 0x721C791F, 0x54000000, 0x94000000, 0x93407C03, 0xAA1503E8, 0x93407D04],
        [0xFC000000, 0xFFFFFFFF, 0xFFFFFFFF, 0xFF00001F, 0xFC000000, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF]
    )

    // CBZ X0,<target>; LDRB W8,[X19,#0xcc]; TBZ W8,#0,<target>;
    // MOV X0,X19; MOV W1,#15000; BL <target>; BL <target>;
    // LDRB W8,[X19,#0xa5a].
    static let setPowerA = pattern(
        "AppleSEPManager::_setPowerState first failure gate",
        [0xB4000000, 0x39433268, 0x36000008, 0xAA1303E0, 0x52875301, 0x94000000, 0x94000000, 0x39696A68],
        [0xFF00001F, 0xFFFFFFFF, 0xFFF8001F, 0xFFFFFFFF, 0xFFFFFFFF, 0xFC000000, 0xFC000000, 0xFFFFFFFF]
    )

    // CBZ X0,<target>; MOV X0,X20; MOV W1,#15000; BL <target>;
    // BL <target>; LDR W8,[X20,#0xc8]; CMP W8,#2; B.NE <target>.
    static let notifyActive = pattern(
        "AppleSEPManager::_notifyOSActiveGated failure gate",
        [0xB4000000, 0xAA1403E0, 0x52875301, 0x94000000, 0x94000000, 0xB940CA88, 0x7100091F, 0x54000001],
        [0xFF00001F, 0xFFFFFFFF, 0xFFFFFFFF, 0xFC000000, 0xFC000000, 0xFFFFFFFF, 0xFFFFFFFF, 0xFF00001F]
    )

    // CBZ X0,<target>; MOV X0,X19; MOV W1,#15000; BL <target>;
    // CBZ X0,<target>; MOV X0,X19; MOV W1,#1; BL <target>.
    static let setPowerB = pattern(
        "AppleSEPManager::_setPowerState second failure gate",
        [0xB4000000, 0xAA1303E0, 0x52875301, 0x94000000, 0xB4000000, 0xAA1303E0, 0x52800021, 0x94000000],
        [0xFF00001F, 0xFFFFFFFF, 0xFFFFFFFF, 0xFC000000, 0xFF00001F, 0xFFFFFFFF, 0xFFFFFFFF, 0xFC000000]
    )

    // B.EQ <target>; MOV W0,#1000; BL <target>; ADD W21,W21,#1;
    // MOV X0,X19; BL <target>; TBZ W0,#0,<target>; LDP FP,LR,[SP,#0x30].
    static let prngReseed = pattern(
        "AppleSEPManager PRNG reseed failure gate",
        [0x54000000, 0x52807D00, 0x94000000, 0x110006B5, 0xAA1303E0, 0x94000000, 0x36000000, 0xA9437BFD],
        [0xFF00001F, 0xFFFFFFFF, 0xFC000000, 0xFFFFFFFF, 0xFFFFFFFF, 0xFC000000, 0xFFF8001F, 0xFFFFFFFF]
    )

    static func pattern(_ name: String, _ values: [UInt32], _ masks: [UInt32]) -> MaskedInstructionPattern {
        MaskedInstructionPattern(name: name, values: values, masks: masks)
    }
}

/// Build a one-instruction kernelcache patch whose original word is read from
/// the input, so the guarded applier checks what this image really holds.
func wordPatch(
    id: String,
    offset: UInt64,
    replacement: UInt32,
    summary: String,
    evidence: [String],
    image: BinaryImage
) throws -> PatchRecord {
    PatchRecord(
        id: id,
        component: "kernelcache",
        offset: offset,
        original: try image.readUInt32(at: offset),
        replacement: replacement,
        summary: summary,
        evidence: evidence
    )
}
