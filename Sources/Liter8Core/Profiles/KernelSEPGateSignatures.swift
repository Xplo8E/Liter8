import Foundation

/// The four failure-gate locator windows for one build family.
///
/// A gate window always starts at the word `KernelSEPSilenceResolver`
/// NOPs. The invariant is semantic, not syntactic: word 0 is the guard
/// that routes the caller into the failure path, so NOPing it keeps the
/// gated body on the execution path ("do not enter the X failure path").
/// On iPhone builds that word is the entry `CBZ X0`; on audioOS 27.3 the
/// gates were restructured and the windows start at the restructured
/// guards instead.
struct KernelSEPGateSet: Sendable {
    let id: String
    let setPowerA: MaskedInstructionPattern
    /// `_notifyOSActiveGated` carried its own wait gate on iPhone builds.
    /// On b520 the kernelcache holds exactly three SEP wait call sites
    /// (two shared plus one dedicated) where the recorded family has
    /// four, and the recorded shape matches nowhere in the image: the
    /// gate was merged, its state check surviving as the first gate's
    /// conditional timeout. `nil` declares that absence and the resolver
    /// skips the anchor instead of guessing a replacement.
    let notifyActive: MaskedInstructionPattern?
    let setPowerB: MaskedInstructionPattern
    let prngReseed: MaskedInstructionPattern
}

/// Build-family-specific gate locators for `KernelSEPSilenceResolver`.
///
/// The families stay separate rather than merging behind looser masks:
/// the b520 gates differ at every recorded word position (verified with
/// `inspect pattern-at` against the recovered sites), so a shared variant
/// would let one build's shapes silently stand in for the other's.
enum KernelSEPGateSignatures {
    /// The recorded iPhone words, validated against device-validated
    /// iPhone 11 kernelcaches. A profile without a `kernel-sep-silence`
    /// variant entry falls back to this set.
    static let recorded = KernelSEPGateSet(
        id: "recorded-iphone-v1",
        setPowerA: KernelAKSResolver.setPowerA,
        notifyActive: KernelAKSResolver.notifyActive,
        setPowerB: KernelAKSResolver.setPowerB,
        prngReseed: KernelAKSResolver.prngReseed
    )

    /// audioOS 27.3 / 24K312 / b520 (HomePod mini, T8006).
    ///
    /// Each window starts at its own patch point, so the resolver's
    /// "NOP word 0" rule keeps its meaning:
    /// - Gate A: `CBNZ W0` after the sendSEPMessage call; the failure
    ///   path assembles an error log, so NOPing it keeps the conditional
    ///   timeout and the wait block on the execution path.
    /// - Gate B: `CBZ X21` argument guard; the failure path returns
    ///   kIOReturnBadArgument, so NOPing it keeps the two-stage wait
    ///   (0xF4240 then 1) on the execution path. The mid-block
    ///   `CBZ W19` stays, mirroring the recorded family's mid-block
    ///   guard that also stays.
    /// - Gate P: `CBZ W21` skip guard; NOPing it makes the reseed body
    ///   run unconditionally, mirroring the recorded `B.EQ` semantics.
    ///   The recorded prngReseed words still match once on b520, but at
    ///   0x18fc56c — a different kext that kept the old shape — so the
    ///   recorded family would silently mispatch here.
    /// - notifyActive: absent; see `KernelSEPGateSet.notifyActive`.
    static let b520V1 = KernelSEPGateSet(
        id: "audioos273-b520-sep-gates-v1",
        // CBNZ W0,<fail>; STR X22,[SP,#0x60]; CMP W25,#0x26;
        // MOV W8,#5000; MOV W9,#10000; CSEL W24,W9,W8,EQ;
        // STR XZR,[SP,#0x80]; ADD X2,SP,#0x80; MOV X0,X24;
        // MOVZ W1,#0x4240; MOVK W1,#0xF,LSL#16; BL <wait thunk>.
        // Branch words are stored pre-masked (values are compared as
        // word & mask == value), so CBNZ W0,<fail> (0x35002620) is
        // pinned to its opcode and tested register only.
        setPowerA: MaskedInstructionPattern(
            name: "b520 AppleSEPManager::_setPowerState first failure gate",
            values: [
                0x3500_0000, 0xF900_33F6, 0x7100_9B3F, 0x5282_7108, 0x5284_E209,
                0x1A88_0138, 0xF900_43FF, 0x9102_03E2, 0xAA18_03E0, 0x5288_4801,
                0x72A0_01E1, 0x9400_0000,
            ],
            masks: [
                0xFF00_001F, 0xFFFF_FFFF, 0xFFFF_FFFF, 0xFFFF_FFFF, 0xFFFF_FFFF,
                0xFFFF_FFFF, 0xFFFF_FFFF, 0xFFFF_FFFF, 0xFFFF_FFFF, 0xFFFF_FFFF,
                0xFFFF_FFFF, 0xFC00_0000,
            ]
        ),
        notifyActive: nil,
        // CBZ X21,<fail>; CBZ W19,<stage2>; ADD X2,SP,#0x28;
        // MOV X0,X19; MOVZ W1,#0x4240; MOVK W1,#0xF,LSL#16;
        // BL <wait thunk>; MOV W0,#0; MOV W1,#1; MOV X2,X21;
        // BL <wait thunk>; MOV W0,#0; MOV W1,#1; MOV X2,X21;
        // BL <stage-2 thunk>. Pre-masked: CBZ X21 (0xB4000AD5) keeps
        // opcode + x21, CBZ W19 (0x340000D3) keeps opcode + w19.
        setPowerB: MaskedInstructionPattern(
            name: "b520 AppleSEPManager::_setPowerState second failure gate",
            values: [
                0xB400_0015, 0x3400_0013, 0x9100_A3E2, 0xAA13_03E0, 0x5288_4801,
                0x72A0_01E1, 0x9400_0000, 0x5280_0000, 0x5280_0021, 0xAA15_03E2,
                0x9400_0000,
            ],
            masks: [
                0xFF00_001F, 0xFF00_001F, 0xFFFF_FFFF, 0xFFFF_FFFF, 0xFFFF_FFFF,
                0xFFFF_FFFF, 0xFC00_0000, 0xFFFF_FFFF, 0xFFFF_FFFF, 0xFFFF_FFFF,
                0xFC00_0000,
            ]
        ),
        // CBZ W21,<skip>; STR XZR,[SP]; MOV X2,SP; MOV W0,#1000;
        // MOVZ W1,#0x4240; MOVK W1,#0xF,LSL#16; BL <wait thunk>;
        // SXTW X1,W19; LDR X0,[X20,#0xF0]; LDR X2,[SP]; BL <reseed>.
        // Pre-masked: CBZ W21 (0x34000195) keeps opcode + w21.
        prngReseed: MaskedInstructionPattern(
            name: "b520 AppleSEPManager PRNG reseed failure gate",
            values: [
                0x3400_0015, 0xF900_03FF, 0x9100_03E2, 0x5280_7D00, 0x5288_4801,
                0x72A0_01E1, 0x9400_0000, 0x9340_7E61, 0xF940_7A80, 0xF940_03E2,
                0x9400_0000,
            ],
            masks: [
                0xFF00_001F, 0xFFFF_FFFF, 0xFFFF_FFFF, 0xFFFF_FFFF, 0xFFFF_FFFF,
                0xFFFF_FFFF, 0xFC00_0000, 0xFFFF_FFFF, 0xFFFF_FFFF, 0xFFFF_FFFF,
                0xFC00_0000,
            ]
        )
    )

    static func variant(named: String) -> KernelSEPGateSet? {
        switch named {
        case recorded.id: return recorded
        case b520V1.id: return b520V1
        default: return nil
        }
    }
}
