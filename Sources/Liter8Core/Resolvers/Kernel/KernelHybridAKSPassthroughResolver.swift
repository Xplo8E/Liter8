import Foundation

/// Hybrid-only `AppleSEPKeyStore` lock/device-state passthrough shim for
/// booting iOS 27 (`24B156`) userland on `22H390` (`boot-hybrid-sep`).
///
/// ### Why `KernelAKSSelector7PassthroughResolver` alone is not enough
///
/// Under `/chosen/ephemeral-storage=1` and `/defaults/no-effaceable-storage=1`,
/// hardware SEPOS has neither a persistent device keybag (`handle == 0`) nor
/// persistent per-user keybags (`handle == -uid`, e.g. `-501` for `mobile`).
/// While standard `MobileKeyBag` callers pass `handle == 0`,
/// `LocalAuthenticationCore` (`-[LACKeyBagStateProviderMKBAdapter state]`) and
/// `LocalAuthenticationEmbeddedUI` pass `@{ @"DeviceHandle": @(userId) }`,
/// which `MobileKeyBag` negates to `aks_get_device_state(-501)` (selector 17)
/// and `MKBUserUnlockedSinceBoot(uid)` passes to `aks_get_lock_state(-501)`
/// (selector 7). Because `KernelAKSSelector7PassthroughResolver` only
/// intercepts `handle == 0`, `-501` falls through to SEPOS, which returns `-3`
/// -> `0xe00002f0` (`kIOReturnNotFound`) and prints `"AppleSEPKeyStore":12674:0:
/// operation failed (sel: 17 ret: e00002f0)`.
///
/// ### Non-regression & SEPOS pass-through boundary
///
/// This resolver is wired **only** into `KernelBootHybridSEPResolver`, keeping
/// `KernelAKSSelector7PassthroughResolver` and non-hybrid `boot-sep` /
/// `boot-sep-tfp0` completely unchanged. For selectors `7` (`aks_get_lock_state`),
/// `17` (`aks_get_device_state`), and `35` (`aks_get_extended_device_state`),
/// it intercepts:
/// - `scalarInputCount == 0` (selector 17/35 implicit handle `0`),
/// - `handle == 0` (`device_keybag_handle`),
/// - `handle == -3` (`session_keybag_handle`, used directly by iOS 27
///   `BiomeFoundation` `+[BMDataProtection isClassCXUnlocked]` via selector 35
///   and `securityd` `octagon-health` via selector 17; on `22H390`
///   `AppleSEPKeyStore`, `-3` calls `current_persona_get()` and fails with
///   `"AppleSEPKeyStore":7832: unexpected session uid: -1` -> `0xe00002c2` on
///   daemons without a kernel persona, and with a `501` persona rewrites to
///   `-501` which is already intercepted), and
/// - canonical sign-extended 32-bit `int32_t` handles with `handle <= -10`
///   (negated per-user UIDs such as `-501`).
///
/// For `24B156` `AppleKeyStore.framework` selectors that gained optional
/// trailing scalar argument(s) compared with `22H390` `AppleSEPKeyStore.kext`
/// (verified via jump-table diff of `0..161` in `22H390` vs `0..168` in
/// `24B156`, where omitting the trailing scalar is semantically identical to
/// passing `0`), the shim clamps `arguments->scalarInputCount` to the `22H390`
/// count **only** when `scalarInput` is non-NULL, the count matches the exact
/// `24B156` arity, and every extra trailing scalar is strictly `0`:
/// - `sel 2` (`__create_bag`): `7 -> 6`
/// - `sel 5` (`__aks_set_system_with_passcode`): `5 -> 4`
/// - `sel 9` (`_aks_unlock_device*`): `4 -> 3`
/// - `sel 12` (`__aks_unlock_bag`): `5 -> 3` or `4 -> 3` (also reaches `kHardDeny` daemons)
/// - `sel 18` (`__aks_recover_with_escrow_bag`): `4 -> 3`
/// - `sel 42` (`__aks_verify_password`): `5 -> 4`
/// - `sel 57` (`__aks_remote_peer_get_state`): `2 -> 1`
/// - `sel 58` (`__aks_remote_peer_drop`): `2 -> 1`
/// - `sel 70` (`_aks_se_recover*`): `4 -> 3`
/// - `sel 72` (`__aks_se_get_reset_token_for_memento_secret`): `4 -> 3`
/// - `sel 105` (`__aks_change_secret_epilogue`): `4 -> 3`
/// - `sel 110` (`__aks_backup_enable_volume`): `3 -> 2`
/// - `sel 124` (`__AKSIdentityChangePasscode`): `2 -> 1`
/// - `sel 126` (`__transfer_primary_identity`): `7 -> 6`
///
/// Any non-zero trailing scalar fails closed to stock `22H390` (returning
/// `0xe00002c2` rather than silently dropping a flag). All other selectors,
/// positive handles (`> 0`, including dynamic `l8sepbag` handles), unrelated
/// system sentinels (`-9 .. -4`, `-2`, `-1`), and non-canonical 64-bit scalar
/// inputs execute the displaced prologue instruction and branch back to
/// `externalMethod + 8` on live hardware SEPOS.
public struct KernelHybridAKSPassthroughResolver: Sendable {
    public static let name = "kernel-hybrid-aks-passthrough"

    static let codeWordCount: Int = 125
    static let shimWordCount: UInt64 = UInt64(codeWordCount + KernelAKSSelector7PassthroughResolver.derByteCount / 4)
    static let passthroughIndex: Int = 123
    static let derBlobIndex: Int = codeWordCount
    private static let sel17CheckOutIndex: Int = 22
    private static let sel17LoopIndex: Int = 32
    private static let sel7Index: Int = 38
    private static let sel7OutIndex: Int = 53
    private static let clampEntryIndex: Int = 63
    private static let sel12Check3Index: Int = 111
    private static let clamp1Index: Int = 116

    public init() {}

    public func resolve(in image: BinaryImage) throws -> [PatchRecord] {
        let layout = try MachOLayout(image: image)
        let target = try resolveTarget(in: image, layout: layout)

        let toCave = try KernelAKSSelector7PassthroughResolver.encodeUnconditionalBranch(
            from: target.branchSite,
            to: target.cave,
            layout: layout,
            description: "AKS externalMethod+4 to hybrid selector-7/17/35 passthrough cave"
        )
        let shimWords = try Self.buildShimWords(
            displaced: target.displaced,
            cave: target.cave,
            resumeSite: target.resumeSite,
            layout: layout
        )

        var patches: [PatchRecord] = [
            PatchRecord(
                id: "kernel.aks.sep.hybrid-passthrough.branch",
                component: "kernelcache",
                offset: target.branchSite,
                original: target.displaced,
                replacement: toCave,
                summary: "Branch AKS externalMethod+4 to hybrid selector-7/17/35 passthrough shim",
                evidence: [
                    "unique relocation-masked AKSUserClient::externalMethod prologue",
                    "entry PACIBSP is preserved; positive handles, -9..-1 sentinels, and other selectors pass through to SEPOS",
                ]
            ),
        ]
        patches.reserveCapacity(1 + Int(Self.shimWordCount))

        for (index, item) in shimWords.enumerated() {
            patches.append(PatchRecord(
                id: "kernel.aks.sep.hybrid-passthrough.shim.\(index)",
                component: "kernelcache",
                offset: target.cave + UInt64(index * 4),
                original: UInt32(0),
                replacement: item.0,
                summary: "Hybrid AKS passthrough shim: \(item.1)",
                evidence: [
                    "verified unclaimed zero-filled executable padding cave in com.apple.kernel __TEXT_EXEC",
                ]
            ))
        }
        return patches
    }

    // MARK: - Anchor Discovery & Idempotency

    private struct ResolvedTarget {
        let branchSite: UInt64
        let resumeSite: UInt64
        let displaced: UInt32
        let cave: UInt64
    }

    private func resolveTarget(in image: BinaryImage, layout: MachOLayout) throws -> ResolvedTarget {
        do {
            let externalMethod = try uniqueMatch(
                KernelAKSResolver.externalMethod,
                then: [KernelAKSResolver.externalMethodA12],
                in: image,
                layout: layout
            )
            guard (externalMethod & 3) == 0 else {
                throw PatchfinderError.invalidFixture(
                    "AKS externalMethod at \(externalMethod.hex) is not 4-byte aligned"
                )
            }
            let entryWord = try image.readUInt32(at: externalMethod)
            guard entryWord == KernelAKSSelector7PassthroughResolver.pacibsp else {
                throw PatchfinderError.invalidFixture(
                    "AKS externalMethod entry at \(externalMethod.hex) is not PACIBSP (\(entryWord.hex))"
                )
            }
            let branchSite = externalMethod + 4
            let resumeSite = externalMethod + 8
            let displaced = try image.readUInt32(at: branchSite)
            guard KernelAKSSelector7PassthroughResolver.isSafeRelocatablePrologue(displaced) else {
                throw PatchfinderError.invalidFixture(
                    "AKS externalMethod+4 at \(branchSite.hex) is not a safe relocatable prologue (\(displaced.hex))"
                )
            }

            let cave = try KernelAKSSelector7PassthroughResolver.resolvePaddingCave(
                near: branchSite,
                shimWordCount: Self.shimWordCount,
                returnBranchWordIndex: Self.passthroughIndex + 1,
                resumeSite: resumeSite,
                checkConditionalBranches: true,
                in: image,
                layout: layout,
                failureReason: "reachable unclaimed padding cave for hybrid AKS passthrough"
            )
            return ResolvedTarget(
                branchSite: branchSite,
                resumeSite: resumeSite,
                displaced: displaced,
                cave: cave
            )
        } catch PatchfinderError.noCandidate {
            return try resolveAlreadyAppliedTarget(in: image, layout: layout)
        }
    }

    private func resolveAlreadyAppliedTarget(
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> ResolvedTarget {
        let patterns = [KernelAKSResolver.externalMethod, KernelAKSResolver.externalMethodA12]
        var matched: (offset: UInt64, expectedDisplaced: UInt32)?

        for pattern in patterns {
            let probe = Self.patchedPrologueProbe(for: pattern)
            do {
                let hit = try probe.uniqueMatch(in: image, layout: layout)
                matched = (hit, pattern.values[1])
                break
            } catch PatchfinderError.noCandidate {
                continue
            }
        }

        guard let (externalMethod, expectedDisplaced) = matched else {
            throw PatchfinderError.noCandidate(
                patterns.map(\.name).joined(separator: " or ")
            )
        }
        guard (externalMethod & 3) == 0 else {
            throw PatchfinderError.invalidFixture(
                "AKS externalMethod at \(externalMethod.hex) is not 4-byte aligned"
            )
        }
        let entryWord = try image.readUInt32(at: externalMethod)
        guard entryWord == KernelAKSSelector7PassthroughResolver.pacibsp else {
            throw PatchfinderError.invalidFixture(
                "AKS externalMethod entry at \(externalMethod.hex) is not PACIBSP (\(entryWord.hex))"
            )
        }

        let branchSite = externalMethod + 4
        let resumeSite = externalMethod + 8
        let branchWord = try image.readUInt32(at: branchSite)
        guard (branchWord & 0xFC00_0000) == 0x1400_0000,
              let branchVA = layout.virtualAddress(forFileOffset: branchSite),
              let caveVA = ARM64.directBranchTarget(instruction: branchWord, at: branchVA),
              let existingCave = layout.fileOffset(forVirtualAddress: caveVA)
        else {
            throw PatchfinderError.noCandidate(
                "AKS hybrid passthrough already-applied branch target is invalid"
            )
        }

        let normalRanges = try KernelAKSSelector7PassthroughResolver.normalKernelExecutableRanges(
            in: image,
            layout: layout
        )
        let caveByteCount = Self.shimWordCount * 4
        guard (existingCave & 3) == 0,
              normalRanges.contains(where: {
                  $0.lowerBound <= existingCave && existingCave + caveByteCount <= $0.upperBound
              })
        else {
            throw PatchfinderError.noCandidate(
                "AKS hybrid passthrough already-applied cave \(existingCave.hex) is outside normal kernel __TEXT_EXEC"
            )
        }

        let displaced = try image.readUInt32(at: existingCave + UInt64(Self.passthroughIndex * 4))
        guard displaced == expectedDisplaced,
              KernelAKSSelector7PassthroughResolver.isSafeRelocatablePrologue(displaced)
        else {
            throw PatchfinderError.noCandidate(
                "AKS hybrid passthrough already-applied displaced prologue mismatch"
            )
        }

        let expectedShim = try Self.buildShimWords(
            displaced: displaced,
            cave: existingCave,
            resumeSite: resumeSite,
            layout: layout
        )
        for (index, item) in expectedShim.enumerated() {
            let actual = try image.readUInt32(at: existingCave + UInt64(index * 4))
            guard actual == item.0 else {
                throw PatchfinderError.noCandidate(
                    "AKS hybrid passthrough already-applied shim mismatch at word \(index)"
                )
            }
        }

        return ResolvedTarget(
            branchSite: branchSite,
            resumeSite: resumeSite,
            displaced: displaced,
            cave: existingCave
        )
    }

    private static func patchedPrologueProbe(for pattern: MaskedInstructionPattern) -> MaskedInstructionPattern {
        var values = pattern.values
        var masks = pattern.masks
        // Replace externalMethod+4 stock prologue check with unconditional `B <imm26>`.
        values[1] = 0x1400_0000
        masks[1] = 0xFC00_0000
        return MaskedInstructionPattern(name: pattern.name, values: values, masks: masks)
    }

    // MARK: - Verified ARM64e Shim Construction (125 Code Words + 30 DER Words)

    private static func cmpW1(_ imm: UInt32) -> UInt32 {
        precondition(imm <= 0xFFF)
        return 0x7100_003F | (imm << 10)
    }

    private static func cmpW8(_ imm: UInt32) -> UInt32 {
        precondition(imm <= 0xFFF)
        return 0x7100_011F | (imm << 10)
    }

    private static func movW9(_ imm: UInt32) -> UInt32 {
        precondition(imm <= 0xFFFF)
        return 0x5280_0009 | (imm << 5)
    }

    private static func buildShimWords(
        displaced: UInt32,
        cave: UInt64,
        resumeSite: UInt64,
        layout: MachOLayout
    ) throws -> [(UInt32, String)] {
        let backToExternalMethod = try KernelAKSSelector7PassthroughResolver.encodeUnconditionalBranch(
            from: cave + UInt64((passthroughIndex + 1) * 4),
            to: resumeSite,
            layout: layout,
            description: "AKS hybrid passthrough cave back to externalMethod+8"
        )
        func bCond(_ cond: UInt32, from: Int, to: Int) -> UInt32 {
            KernelAKSSelector7PassthroughResolver.bCond(cond, from: from, to: to)
        }
        func bRel(from: Int, to: Int) -> UInt32 {
            let delta = to - from
            precondition((-(1 << 25)..<(1 << 25)).contains(delta))
            return 0x1400_0000 | (UInt32(bitPattern: Int32(delta)) & 0x03FF_FFFF)
        }
        func cbz(is64: Bool, nz: Bool, reg: UInt32, from: Int, to: Int) -> UInt32 {
            KernelAKSSelector7PassthroughResolver.cbz(is64: is64, nz: nz, reg: reg, from: from, to: to)
        }
        func adr(reg: UInt32, from: Int, to: Int) -> UInt32 {
            KernelAKSSelector7PassthroughResolver.adr(reg: reg, from: from, to: to)
        }
        let pt = passthroughIndex

        // Volatile scratch registers X8..X11 and NZCV only; X0..X7, X19..X29, SP, and X30 stay intact.
        var shimWords: [(UInt32, String)] = [
            // 0..5: dispatch selector 7, 17 (0x11), or 35 (0x23); others check zero-trailing-scalar clamp
            (0x7100_1C3F, "CMP W1,#7 - recognize aks_get_lock_state"),
            (bCond(0, from: 1, to: sel7Index), "B.EQ sel7"),
            (0x7100_443F, "CMP W1,#17 - recognize aks_get_device_state (0x11)"),
            (bCond(0, from: 3, to: 6), "B.EQ sel17_35"),
            (0x7100_8C3F, "CMP W1,#35 - recognize aks_get_extended_device_state (0x23)"),
            (bCond(1, from: 5, to: clampEntryIndex), "B.NE clampEntry"),

            // 6..21: sel17_35 handle check (scalarInputCount==0, or handle==0 || handle==-3 || canonical int32 <= -10)
            (cbz(is64: true, nz: false, reg: 2, from: 6, to: pt), "CBZ X2,passthrough"),
            (0xB940_2848, "LDR W8,[X2,#0x28] - load scalarInputCount"),
            (cbz(is64: false, nz: false, reg: 8, from: 8, to: sel17CheckOutIndex), "CBZ W8,sel17CheckOut (implicit handle 0)"),
            (0x7100_051F, "CMP W8,#1"),
            (bCond(1, from: 10, to: pt), "B.NE passthrough"),
            (0xF940_1048, "LDR X8,[X2,#0x20] - load scalarInput"),
            (cbz(is64: true, nz: false, reg: 8, from: 12, to: pt), "CBZ X8,passthrough"),
            (0xF940_010A, "LDR X10,[X8] - load keybag handle"),
            (cbz(is64: true, nz: false, reg: 10, from: 14, to: sel17CheckOutIndex), "CBZ X10,sel17CheckOut (handle 0)"),
            (0x9340_7D4B, "SXTW X11,W10 - sign-extend low 32-bit handle"),
            (0xEB0B_015F, "CMP X10,X11 - require canonical int32 handle"),
            (bCond(1, from: 17, to: pt), "B.NE passthrough (non-canonical 64-bit handle)"),
            (0xB100_0D5F, "CMN X10,#3 - test handle == -3 (session_keybag_handle, overflow-free for canonical int32)"),
            (bCond(0, from: 19, to: sel17CheckOutIndex), "B.EQ sel17CheckOut (-3 session handle)"),
            (0xB100_255F, "CMN X10,#9 - test handle + 9 >= 0 (overflow-free for int32)"),
            (bCond(10, from: 21, to: pt), "B.GE passthrough (-9..-4, -2, -1 sentinels and >0 l8sepbag handles)"),

            // 22..37: sel17CheckOut - copy 120-byte SEPOS DER state into arguments->structureOutput
            (0xF940_3448, "LDR X8,[X2,#0x68] - load structureOutputDescriptor"),
            (cbz(is64: true, nz: true, reg: 8, from: 23, to: pt), "CBNZ X8,passthrough (inline buffer only)"),
            (0xF940_2C49, "LDR X9,[X2,#0x58] - load structureOutput"),
            (cbz(is64: true, nz: false, reg: 9, from: 25, to: pt), "CBZ X9,passthrough"),
            (0xB940_6048, "LDR W8,[X2,#0x60] - load structureOutputSize"),
            (0x7101_E11F, "CMP W8,#120 - verify output capacity"),
            (bCond(3, from: 28, to: pt), "B.LO passthrough"),
            (0xD280_0F08, "MOV X8,#120 - DER payload length"),
            (0xB900_6048, "STR W8,[X2,#0x60] - write actual structureOutputSize"),
            (adr(reg: 10, from: 31, to: derBlobIndex), "ADR X10,derBlob"),
            (0xF100_2108, "SUBS X8,X8,#8 - copy loop"),
            (0xF868_694B, "LDR X11,[X10,X8]"),
            (0xF828_692B, "STR X11,[X9,X8]"),
            (bCond(1, from: 35, to: sel17LoopIndex), "B.NE loop"),
            (0xD280_0000, "MOV X0,#0 - return KERN_SUCCESS"),
            (0xD65F_0FFF, "RETAB - authenticated return for selector 17/35"),

            // 38..52: sel7 (aks_get_lock_state: handle == 0 || handle == -3 || (canonical int32 && handle <= -10))
            (cbz(is64: true, nz: false, reg: 2, from: 38, to: pt), "CBZ X2,passthrough"),
            (0xF940_1048, "LDR X8,[X2,#0x20] - load scalarInput"),
            (cbz(is64: true, nz: false, reg: 8, from: 40, to: pt), "CBZ X8,passthrough"),
            (0xB940_2849, "LDR W9,[X2,#0x28] - load scalarInputCount"),
            (0x7100_053F, "CMP W9,#1"),
            (bCond(1, from: 43, to: pt), "B.NE passthrough"),
            (0xF940_010A, "LDR X10,[X8] - load keybag handle"),
            (cbz(is64: true, nz: false, reg: 10, from: 45, to: sel7OutIndex), "CBZ X10,sel7Out (handle 0)"),
            (0x9340_7D4B, "SXTW X11,W10 - sign-extend low 32-bit handle"),
            (0xEB0B_015F, "CMP X10,X11 - require canonical int32 handle"),
            (bCond(1, from: 48, to: pt), "B.NE passthrough (non-canonical 64-bit handle)"),
            (0xB100_0D5F, "CMN X10,#3 - test handle == -3 (session_keybag_handle, overflow-free for canonical int32)"),
            (bCond(0, from: 50, to: sel7OutIndex), "B.EQ sel7Out (-3 session handle)"),
            (0xB100_255F, "CMN X10,#9 - test handle + 9 >= 0 (overflow-free for int32)"),
            (bCond(10, from: 52, to: pt), "B.GE passthrough (-9..-4, -2, -1 sentinels and >0 l8sepbag handles)"),

            // 53..62: sel7Out -> 0x04000006 (noPin | beenUnlocked)
            (0xF940_2449, "LDR X9,[X2,#0x48] - load scalarOutput"),
            (cbz(is64: true, nz: false, reg: 9, from: 54, to: pt), "CBZ X9,passthrough"),
            (0xB940_5048, "LDR W8,[X2,#0x50] - load scalarOutputCount"),
            (0x7100_051F, "CMP W8,#1"),
            (bCond(1, from: 57, to: pt), "B.NE passthrough"),
            (0x5280_00C8, "MOV W8,#6 - noPin | beenUnlocked low bits"),
            (0x72A0_8008, "MOVK W8,#0x0400,LSL#16 - 0x04000006 matching SEPOS"),
            (0xF900_0128, "STR X8,[X9] - write synthesized lock state"),
            (0xD280_0000, "MOV X0,#0 - return KERN_SUCCESS"),
            (0xD65F_0FFF, "RETAB - authenticated return matching entry PACIBSP"),

            // 63..66: clampEntry - guard arguments != NULL && scalarInput != NULL
            (cbz(is64: true, nz: false, reg: 2, from: 63, to: pt), "CBZ X2,passthrough"),
            (0xB940_2848, "LDR W8,[X2,#0x28] - load scalarInputCount"),
            (0xF940_104A, "LDR X10,[X2,#0x20] - load scalarInput"),
            (cbz(is64: true, nz: false, reg: 10, from: 66, to: pt), "CBZ X10,passthrough"),

            // 67..74: oldCount=1 (24B156 count 2 -> 1): sel 57, 58, 124
            (cmpW1(57), "CMP W1,#57 - __aks_remote_peer_get_state"),
            (bCond(0, from: 68, to: 73), "B.EQ set_old_1"),
            (cmpW1(58), "CMP W1,#58 - __aks_remote_peer_drop"),
            (bCond(0, from: 70, to: 73), "B.EQ set_old_1"),
            (cmpW1(124), "CMP W1,#124 - __AKSIdentityChangePasscode"),
            (bCond(1, from: 72, to: 75), "B.NE check_old_2"),
            (movW9(1), "MOV W9,#1"),
            (bRel(from: 74, to: clamp1Index), "B clamp1"),

            // 75..78: oldCount=2 (24B156 count 3 -> 2): sel 110
            (cmpW1(110), "CMP W1,#110 - __aks_backup_enable_volume"),
            (bCond(1, from: 76, to: 79), "B.NE check_old_3"),
            (movW9(2), "MOV W9,#2"),
            (bRel(from: 78, to: clamp1Index), "B clamp1"),

            // 79..90: oldCount=3 (24B156 count 4 -> 3): sel 9, 18, 70, 72, 105
            (cmpW1(9), "CMP W1,#9 - _aks_unlock_device*"),
            (bCond(0, from: 80, to: 89), "B.EQ set_old_3"),
            (cmpW1(18), "CMP W1,#18 - __aks_recover_with_escrow_bag"),
            (bCond(0, from: 82, to: 89), "B.EQ set_old_3"),
            (cmpW1(70), "CMP W1,#70 - _aks_se_recover*"),
            (bCond(0, from: 84, to: 89), "B.EQ set_old_3"),
            (cmpW1(72), "CMP W1,#72 - __aks_se_get_reset_token_for_memento_secret"),
            (bCond(0, from: 86, to: 89), "B.EQ set_old_3"),
            (cmpW1(105), "CMP W1,#105 - __aks_change_secret_epilogue"),
            (bCond(1, from: 88, to: 91), "B.NE check_old_4"),
            (movW9(3), "MOV W9,#3"),
            (bRel(from: 90, to: clamp1Index), "B clamp1"),

            // 91..96: oldCount=4 (24B156 count 5 -> 4): sel 5, 42
            (cmpW1(5), "CMP W1,#5 - __aks_set_system_with_passcode"),
            (bCond(0, from: 92, to: 95), "B.EQ set_old_4"),
            (cmpW1(42), "CMP W1,#42 - __aks_verify_password"),
            (bCond(1, from: 94, to: 97), "B.NE check_old_6"),
            (movW9(4), "MOV W9,#4"),
            (bRel(from: 96, to: clamp1Index), "B clamp1"),

            // 97..102: oldCount=6 (24B156 count 7 -> 6): sel 2, 126
            (cmpW1(2), "CMP W1,#2 - __create_bag"),
            (bCond(0, from: 98, to: 101), "B.EQ set_old_6"),
            (cmpW1(126), "CMP W1,#126 - __transfer_primary_identity"),
            (bCond(1, from: 100, to: 103), "B.NE check_sel_12"),
            (movW9(6), "MOV W9,#6"),
            (bRel(from: 102, to: clamp1Index), "B clamp1"),

            // 103..115: sel 12 (__aks_unlock_bag): 5->3 or 4->3 iff trailing scalar(s) == 0
            (cmpW1(12), "CMP W1,#12 - __aks_unlock_bag"),
            (bCond(1, from: 104, to: pt), "B.NE passthrough"),
            (cmpW8(4), "CMP W8,#4"),
            (bCond(0, from: 106, to: sel12Check3Index), "B.EQ sel12Check3"),
            (cmpW8(5), "CMP W8,#5"),
            (bCond(1, from: 108, to: pt), "B.NE passthrough"),
            (0xF940_114B, "LDR X11,[X10,#0x20] - load scalarInput[4] (flags)"),
            (cbz(is64: true, nz: true, reg: 11, from: 110, to: pt), "CBNZ X11,passthrough (preserve non-zero flags)"),
            (0xF940_0D4B, "LDR X11,[X10,#0x18] - load scalarInput[3] (flags & 1)"),
            (cbz(is64: true, nz: true, reg: 11, from: 112, to: pt), "CBNZ X11,passthrough (preserve non-zero flags)"),
            (movW9(3), "MOV W9,#3 - 22H390 aks_unlock_bag arity"),
            (0xB900_2849, "STR W9,[X2,#0x28] - clamp scalarInputCount to 3"),
            (bRel(from: 115, to: pt), "B passthrough"),

            // 116..122: clamp1 - require scalarInputCount == old+1 && scalarInput[old] == 0
            (0x1100_052B, "ADD W11,W9,#1 - expected 24B156 arity"),
            (0x6B0B_011F, "CMP W8,W11"),
            (bCond(1, from: 118, to: pt), "B.NE passthrough"),
            (0xD37D_F12B, "LSL X11,X9,#3 - trailing scalar byte offset"),
            (0xF86B_694B, "LDR X11,[X10,X11] - load trailing optional scalar"),
            (cbz(is64: true, nz: true, reg: 11, from: 121, to: pt), "CBNZ X11,passthrough (fail closed on non-zero flag)"),
            (0xB900_2849, "STR W9,[X2,#0x28] - clamp scalarInputCount to 22H390 arity"),

            // 123..124: passthrough tail
            (displaced, "execute displaced externalMethod+4 prologue instruction"),
            (backToExternalMethod, "B externalMethod+8 - resume stock hardware SEPOS path"),
        ]
        precondition(shimWords.count == codeWordCount)

        for (wordIndex, word) in KernelAKSSelector7PassthroughResolver.unlockedDisabledStateDERWords().enumerated() {
            shimWords.append((word, "SEPOS unlocked/disabled state DER word \(wordIndex)"))
        }
        precondition(UInt64(shimWords.count) == shimWordCount)
        return shimWords
    }
}
