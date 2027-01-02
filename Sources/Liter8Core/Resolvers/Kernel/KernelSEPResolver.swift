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

    public func resolve(in image: BinaryImage) throws -> [PatchRecord] {
        let layout = try MachOLayout(image: image)
        let startCall = try uniqueMatch(
            Self.aksStartCall,
            then: [Self.aksStartCallA12],
            in: image,
            layout: layout
        )
        let externalMethod = try uniqueMatch(
            Self.externalMethod,
            then: [Self.externalMethodA12],
            in: image,
            layout: layout
        )
        let logCall = try Self.externalMethodLog.uniqueMatch(in: image, layout: layout)

        var patches: [PatchRecord] = [
            try wordPatch(
                id: "kernel.aks.start.sep-call",
                offset: startCall,
                replacement: ARM64.nop,
                summary: "Skip the SEP-dependent call in AKSUserClient::start",
                evidence: ["unique relocation-masked AKS start-call body"],
                image: image
            ),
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

/// Pass-through lock/device-state shim for `--with-sep` boots.
///
/// With `/chosen/ephemeral-storage=1`, System Keybag slot `0` is not loaded, so
/// `aks_get_lock_state(0)` (selector 7), `aks_get_device_state(0)` (selector 17),
/// and `aks_get_extended_device_state(0)` (selector 35) return `kIOReturnNotFound`,
/// causing `MobileKeyBag`/`SpringBoard` to lock behind a passcode screen.
///
/// This resolver keeps `AKSUserClient::start` untouched and branches from
/// `externalMethod + 4` (after `PACIBSP`) into a verified normal-kernel
/// `__TEXT_EXEC` padding cave that handles **only** `handle == 0` for:
/// - selector `7` (`aks_get_lock_state`): writes `0x04000006` (`noPin | beenUnlocked`)
/// - selectors `17` (`0x11`) & `35` (`0x23`) (`aks_get[_extended]_device_state`):
///   copies the 120-byte SEPOS DER state dictionary (`bh=0`, `sls=3`
///   [`kMobileKeyBagDisabled`], `ss=0x04000006`) into `arguments->structureOutput`
///   and sets `arguments->structureOutputSize = 120`.
///
/// Every other selector and every non-zero keybag handle executes the displaced
/// prologue instruction and branches back to `externalMethod + 8`, talking
/// directly to live hardware SEPOS.
public struct KernelAKSSelector7PassthroughResolver: Sendable {
    public static let name = "kernel-aks-selector7-passthrough"
    static let pacibsp: UInt32 = 0xD503_237F
    private static let codeWordCount: Int = 51
    static let derByteCount: Int = 120
    private static let shimWordCount: UInt64 = UInt64(codeWordCount + derByteCount / 4)

    /// Exact 120-byte DER dictionary captured from live A12 hardware SEPOS
    /// (`aks_get_device_state` / `aks_get_extended_device_state`) on an unlocked
    /// no-PIN keybag, with `bh` (bag handle) set to `0` (`device_keybag_handle`):
    /// `bh=0, mua=11, sb=0, sfa=0, sgs=0, sls=3 (kMobileKeyBagDisabled),
    /// sms=0, srcd=0, ss=0x04000006 (noPin|beenUnlocked), uuuid=16x00`.
    static let unlockedDisabledStateDER: [UInt8] = [
        0x31, 0x76,
        0x30, 0x07, 0x0c, 0x02, 0x62, 0x68, 0x02, 0x01, 0x00,
        0x30, 0x08, 0x0c, 0x03, 0x6d, 0x75, 0x61, 0x02, 0x01, 0x0b,
        0x30, 0x07, 0x0c, 0x02, 0x73, 0x62, 0x02, 0x01, 0x00,
        0x30, 0x08, 0x0c, 0x03, 0x73, 0x66, 0x61, 0x02, 0x01, 0x00,
        0x30, 0x08, 0x0c, 0x03, 0x73, 0x67, 0x73, 0x02, 0x01, 0x00,
        0x30, 0x08, 0x0c, 0x03, 0x73, 0x6c, 0x73, 0x02, 0x01, 0x03,
        0x30, 0x08, 0x0c, 0x03, 0x73, 0x6d, 0x73, 0x02, 0x01, 0x00,
        0x30, 0x09, 0x0c, 0x04, 0x73, 0x72, 0x63, 0x64, 0x02, 0x01, 0x00,
        0x30, 0x0a, 0x0c, 0x02, 0x73, 0x73, 0x02, 0x04, 0x04, 0x00, 0x00, 0x06,
        0x30, 0x19, 0x0c, 0x05, 0x75, 0x75, 0x75, 0x69, 0x64, 0x04, 0x10,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ]

    public init() {}

    public func resolve(in image: BinaryImage) throws -> [PatchRecord] {
        let layout = try MachOLayout(image: image)
        let externalMethod = try uniqueMatch(
            KernelAKSResolver.externalMethod,
            then: [KernelAKSResolver.externalMethodA12],
            in: image,
            layout: layout
        )
        let entryWord = try image.readUInt32(at: externalMethod)
        guard entryWord == Self.pacibsp else {
            throw PatchfinderError.invalidFixture(
                "AKS externalMethod entry at \(externalMethod.hex) is not PACIBSP (\(entryWord.hex))"
            )
        }
        let branchSite = externalMethod + 4
        let resumeSite = externalMethod + 8
        let displaced = try image.readUInt32(at: branchSite)
        guard Self.isSafeRelocatablePrologue(displaced) else {
            throw PatchfinderError.invalidFixture(
                "AKS externalMethod+4 at \(branchSite.hex) is not a safe relocatable prologue (\(displaced.hex))"
            )
        }

        let cave = try Self.resolvePaddingCave(
            near: branchSite,
            shimWordCount: Self.shimWordCount,
            in: image,
            layout: layout,
            failureReason: "reachable unclaimed padding cave for AKS selector-7 passthrough"
        )
        let passthroughIndex = 49
        let derBlobIndex = Self.codeWordCount
        let toCave = try Self.encodeUnconditionalBranch(
            from: branchSite,
            to: cave,
            layout: layout,
            description: "AKS externalMethod+4 to selector-7/17/35 passthrough cave"
        )
        let backToExternalMethod = try Self.encodeUnconditionalBranch(
            from: cave + UInt64((passthroughIndex + 1) * 4),
            to: resumeSite,
            layout: layout,
            description: "AKS selector-7/17/35 passthrough cave back to externalMethod+8"
        )

        func bCond(_ cond: UInt32, from: Int, to: Int) -> UInt32 {
            Self.bCond(cond, from: from, to: to)
        }
        func cbz(is64: Bool, nz: Bool, reg: UInt32, from: Int, to: Int) -> UInt32 {
            Self.cbz(is64: is64, nz: nz, reg: reg, from: from, to: to)
        }
        func adr(reg: UInt32, from: Int, to: Int) -> UInt32 {
            Self.adr(reg: reg, from: from, to: to)
        }

        let sel17CheckOut = 15
        let sel17Loop = 24
        let sel7Index = 30

        // Volatile scratch registers X8..X11 only; X0..X7, SP, and X30 stay intact.
        var shimWords: [(UInt32, String)] = [
            // 0..5: dispatch selector 7, 17 (0x11), or 35 (0x23)
            (0x7100_1C3F, "CMP W1,#7 - recognize aks_get_lock_state"),
            (bCond(0, from: 1, to: sel7Index), "B.EQ sel7"),
            (0x7100_443F, "CMP W1,#17 - recognize aks_get_device_state (0x11)"),
            (bCond(0, from: 3, to: 6), "B.EQ sel17_35"),
            (0x7100_8C3F, "CMP W1,#35 - recognize aks_get_extended_device_state (0x23)"),
            (bCond(1, from: 5, to: passthroughIndex), "B.NE passthrough"),

            // 6..14: sel17_35 handle check (accepts scalarInputCount==0 or scalarInput[0]==0)
            (cbz(is64: true, nz: false, reg: 2, from: 6, to: passthroughIndex), "CBZ X2,passthrough"),
            (0xB940_2848, "LDR W8,[X2,#0x28] - load scalarInputCount"),
            (cbz(is64: false, nz: false, reg: 8, from: 8, to: sel17CheckOut), "CBZ W8,sel17CheckOut (implicit handle 0)"),
            (0x7100_051F, "CMP W8,#1"),
            (bCond(1, from: 10, to: passthroughIndex), "B.NE passthrough"),
            (0xF940_1048, "LDR X8,[X2,#0x20] - load scalarInput"),
            (cbz(is64: true, nz: false, reg: 8, from: 12, to: passthroughIndex), "CBZ X8,passthrough"),
            (0xF940_010A, "LDR X10,[X8] - load keybag handle"),
            (cbz(is64: true, nz: true, reg: 10, from: 14, to: passthroughIndex), "CBNZ X10,passthrough (handle 0 only)"),

            // 15..29: sel17CheckOut - copy 120-byte SEPOS DER state into arguments->structureOutput
            (0xF940_3448, "LDR X8,[X2,#0x68] - load structureOutputDescriptor"),
            (cbz(is64: true, nz: true, reg: 8, from: 16, to: passthroughIndex), "CBNZ X8,passthrough (inline buffer only)"),
            (0xF940_2C49, "LDR X9,[X2,#0x58] - load structureOutput"),
            (cbz(is64: true, nz: false, reg: 9, from: 18, to: passthroughIndex), "CBZ X9,passthrough"),
            (0xB940_6048, "LDR W8,[X2,#0x60] - load structureOutputSize"),
            (0x7101_E11F, "CMP W8,#120 - verify output capacity"),
            (bCond(3, from: 21, to: passthroughIndex), "B.LO passthrough"),
            (0xD280_0F08, "MOV X8,#120 - DER payload length"),
            (0xB900_6048, "STR W8,[X2,#0x60] - write actual structureOutputSize"),
            // 24: ADR X10, derBlob (note: loop starts at 25! adjust sel17Loop below)
            (adr(reg: 10, from: 24, to: derBlobIndex), "ADR X10,derBlob"),
            (0xF100_2108, "SUBS X8,X8,#8 - copy loop"),
            (0xF868_694B, "LDR X11,[X10,X8]"),
            (0xF828_692B, "STR X11,[X9,X8]"),
            (bCond(1, from: 28, to: 25), "B.NE loop"),
            (0xD280_0000, "MOV X0,#0 - return KERN_SUCCESS"),

            // 30: RETAB for sel17_35 (wait: sel7Index shifted by 1; keep exact indices below!)
            (0xD65F_0FFF, "RETAB - authenticated return for selector 17/35"),

            // 31..48: sel7 (aks_get_lock_state, handle 0 -> 0x04000006)
            (cbz(is64: true, nz: false, reg: 2, from: 31, to: passthroughIndex), "CBZ X2,passthrough"),
            (0xF940_1048, "LDR X8,[X2,#0x20] - load scalarInput"),
            (cbz(is64: true, nz: false, reg: 8, from: 33, to: passthroughIndex), "CBZ X8,passthrough"),
            (0xB940_2849, "LDR W9,[X2,#0x28] - load scalarInputCount"),
            (0x7100_053F, "CMP W9,#1"),
            (bCond(1, from: 36, to: passthroughIndex), "B.NE passthrough"),
            (0xF940_010A, "LDR X10,[X8] - load keybag handle"),
            (cbz(is64: true, nz: true, reg: 10, from: 38, to: passthroughIndex), "CBNZ X10,passthrough (handle 0 only)"),
            (0xF940_2449, "LDR X9,[X2,#0x48] - load scalarOutput"),
            (cbz(is64: true, nz: false, reg: 9, from: 40, to: passthroughIndex), "CBZ X9,passthrough"),
            (0xB940_5048, "LDR W8,[X2,#0x50] - load scalarOutputCount"),
            (0x7100_051F, "CMP W8,#1"),
            (bCond(1, from: 43, to: passthroughIndex), "B.NE passthrough"),
            (0x5280_00C8, "MOV W8,#6 - noPin | beenUnlocked low bits"),
            (0x72A0_8008, "MOVK W8,#0x0400,LSL#16 - 0x04000006 matching SEPOS"),
            (0xF900_0128, "STR X8,[X9] - write synthesized state for handle 0"),
            (0xD280_0000, "MOV X0,#0 - return KERN_SUCCESS"),
            (0xD65F_0FFF, "RETAB - authenticated return matching entry PACIBSP"),

            // 49..50: passthrough tail
            (displaced, "execute displaced externalMethod+4 prologue instruction"),
            (backToExternalMethod, "B externalMethod+8 - resume stock hardware SEPOS path"),
        ]
        precondition(shimWords.count == Self.codeWordCount)
        // Fix index 1 branch target to exact sel7 start (31)
        shimWords[1] = (bCond(0, from: 1, to: 31), "B.EQ sel7")
        _ = sel17Loop

        for (wordIndex, word) in Self.unlockedDisabledStateDERWords().enumerated() {
            shimWords.append((word, "SEPOS unlocked/disabled state DER word \(wordIndex)"))
        }
        precondition(UInt64(shimWords.count) == Self.shimWordCount)

        var patches: [PatchRecord] = [
            try wordPatch(
                id: "kernel.aks.sep.selector7-passthrough.branch",
                offset: branchSite,
                replacement: toCave,
                summary: "Branch AKS externalMethod+4 to selector-7 handle-0 passthrough shim",
                evidence: [
                    "unique relocation-masked AKSUserClient::externalMethod prologue",
                    "entry PACIBSP is preserved; non-zero handles and other selectors pass through to SEPOS",
                ],
                image: image
            ),
        ]
        for (index, item) in shimWords.enumerated() {
            patches.append(try wordPatch(
                id: "kernel.aks.sep.selector7-passthrough.shim.\(index)",
                offset: cave + UInt64(index * 4),
                replacement: item.0,
                summary: "AKS selector-7 passthrough shim: \(item.1)",
                evidence: [
                    "verified unclaimed zero-filled executable padding cave reachable from AKS externalMethod",
                ],
                image: image
            ))
        }
        return patches
    }

    static func unlockedDisabledStateDERWords() -> [UInt32] {
        (0..<(derByteCount / 4)).map { wordIndex in
            let base = wordIndex * 4
            return UInt32(unlockedDisabledStateDER[base])
                | (UInt32(unlockedDisabledStateDER[base + 1]) << 8)
                | (UInt32(unlockedDisabledStateDER[base + 2]) << 16)
                | (UInt32(unlockedDisabledStateDER[base + 3]) << 24)
        }
    }

    static func bCond(_ cond: UInt32, from: Int, to: Int) -> UInt32 {
        let delta = Int32(to - from)
        precondition(delta >= -(1 << 18) && delta < (1 << 18), "B.cond target out of imm19 range")
        return 0x5400_0000 | ((UInt32(bitPattern: delta) & 0x7_FFFF) << 5) | (cond & 0xF)
    }

    static func cbz(is64: Bool, nz: Bool, reg: UInt32, from: Int, to: Int) -> UInt32 {
        let delta = Int32(to - from)
        precondition(delta >= -(1 << 18) && delta < (1 << 18), "CBZ/CBNZ target out of imm19 range")
        let base: UInt32 = (is64 ? 0xB400_0000 : 0x3400_0000) | (nz ? 0x0100_0000 : 0)
        return base | ((UInt32(bitPattern: delta) & 0x7_FFFF) << 5) | (reg & 0x1F)
    }

    static func adr(reg: UInt32, from: Int, to: Int) -> UInt32 {
        let byteDelta = Int32((to - from) * 4)
        precondition(byteDelta >= -(1 << 20) && byteDelta < (1 << 20), "ADR target out of imm21 range")
        let raw = UInt32(bitPattern: byteDelta)
        let immlo = raw & 0x3
        let immhi = (raw >> 2) & 0x7_FFFF
        return 0x1000_0000 | (immlo << 29) | (immhi << 5) | (reg & 0x1F)
    }

    static func isSafeRelocatablePrologue(_ word: UInt32) -> Bool {
        // SUB SP, SP, #imm12 (with optional LSL #12): 0xD100_03FF mask 0xFF80_03FF
        if (word & 0xFF80_03FF) == 0xD100_03FF {
            return true
        }
        // STP Xt1, Xt2, [SP, #imm] (signed offset or pre-index): base Rn == 31 (SP)
        if (word & 0x7EC0_03E0) == 0x2900_03E0 {
            return true
        }
        return false
    }

    static func encodeUnconditionalBranch(
        from sourceOffset: UInt64,
        to targetOffset: UInt64,
        layout: MachOLayout,
        description: String
    ) throws -> UInt32 {
        guard let sourceVA = layout.virtualAddress(forFileOffset: sourceOffset),
              let targetVA = layout.virtualAddress(forFileOffset: targetOffset)
        else {
            throw PatchfinderError.invalidFixture("missing VA for \(description)")
        }
        let byteDelta = Int64(bitPattern: targetVA &- sourceVA)
        guard (byteDelta & 3) == 0 else {
            throw PatchfinderError.invalidFixture("unaligned branch for \(description)")
        }
        let wordDelta = byteDelta >> 2
        guard wordDelta >= -(1 << 25), wordDelta < (1 << 25) else {
            throw PatchfinderError.invalidFixture("branch out of ±128MiB range for \(description)")
        }
        return 0x1400_0000 | UInt32(truncatingIfNeeded: wordDelta & 0x03FF_FFFF)
    }

    static func resolvePaddingCave(
        near anchor: UInt64,
        shimWordCount: UInt64,
        returnBranchWordIndex: Int? = nil,
        resumeSite: UInt64? = nil,
        checkConditionalBranches: Bool = false,
        in image: BinaryImage,
        layout: MachOLayout,
        failureReason: String
    ) throws -> UInt64 {
        let minimumWords = shimWordCount * 2
        let scanRanges = try normalKernelExecutableRanges(in: image, layout: layout)
        var candidates: [(offset: UInt64, words: UInt64)] = []

        image.withRawBuffer { raw in
            let imageEnd = UInt64(raw.count)
            for range in scanRanges {
                let upper = min(range.upperBound, imageEnd)
                guard upper > range.lowerBound, upper >= 4 else { continue }
                let last = Int(upper - 4)
                var runStart: UInt64?
                var offset = Int((range.lowerBound + 3) & ~UInt64(3))
                while offset <= last {
                    let word = UInt32(littleEndian: raw.loadUnaligned(fromByteOffset: offset, as: UInt32.self))
                    if word == 0 {
                        if runStart == nil { runStart = UInt64(offset) }
                    } else {
                        if let start = runStart {
                            let words = (UInt64(offset) - start) / 4
                            if words >= minimumWords, start > range.lowerBound {
                                candidates.append((start, words))
                            }
                        }
                        runStart = nil
                    }
                    offset += 4
                }
            }
        }

        // Sort smallest-first like Valeria, but claim the *tail* of the run so
        // this shim never collides with Valeria's start-of-run reservation.
        candidates.sort { $0.words == $1.words ? $0.offset < $1.offset : $0.words < $1.words }

        var reachable: [Range<UInt64>] = []
        for candidate in candidates {
            let cave = candidate.offset + (candidate.words - shimWordCount) * 4
            let reserved = cave..<(cave + shimWordCount * 4)
            guard (try? encodeUnconditionalBranch(
                from: anchor,
                to: cave,
                layout: layout,
                description: "reachability check"
            )) != nil else {
                continue
            }
            if let returnWordIndex = returnBranchWordIndex, let resumeSite {
                guard (try? encodeUnconditionalBranch(
                    from: cave + UInt64(returnWordIndex * 4),
                    to: resumeSite,
                    layout: layout,
                    description: "return reachability check"
                )) != nil else {
                    continue
                }
            }
            reachable.append(reserved)
        }
        if let winner = firstUnclaimedCave(
            in: reachable,
            checkConditionalBranches: checkConditionalBranches,
            image: image,
            layout: layout
        ) {
            return winner.lowerBound
        }
        throw PatchfinderError.noCandidate(failureReason)
    }

    /// Returns normal EL1 executable ranges from the `com.apple.kernel`
    /// `LC_FILESET_ENTRY` when present so the cave never lands in `__PPLTEXT`
    /// (which sits between `com.apple.kernel` and kexts inside the top-level
    /// fileset `__TEXT_EXEC` segment and faults on normal EL1 execution).
    static func normalKernelExecutableRanges(
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> [Range<UInt64>] {
        let commandCount = try image.readUInt32(at: 16)
        var commandOffset: UInt64 = 32
        var filesetKernelOffset: UInt64?

        for _ in 0..<commandCount {
            let cmd = try image.readUInt32(at: commandOffset)
            let cmdSize = UInt64(try image.readUInt32(at: commandOffset + 4))
            guard cmdSize >= 8 else { break }
            if cmd == 0x8000_0035 { // LC_FILESET_ENTRY
                let fileOffset = try image.readUInt64(at: commandOffset + 16)
                let nameOffset = UInt64(try image.readUInt32(at: commandOffset + 24))
                if nameOffset < cmdSize {
                    let raw = try image.bytes(at: commandOffset + nameOffset, count: Int(cmdSize - nameOffset))
                    let entryName = String(decoding: raw.prefix { $0 != 0 }, as: UTF8.self)
                    if entryName == "com.apple.kernel" {
                        filesetKernelOffset = fileOffset
                        break
                    }
                }
            }
            commandOffset += cmdSize
        }

        guard let kernelHeader = filesetKernelOffset else {
            return layout.executableFileRanges
        }

        let innerCommands = try image.readUInt32(at: kernelHeader + 16)
        var innerOffset = kernelHeader + 32
        var ranges: [Range<UInt64>] = []
        for _ in 0..<innerCommands {
            let cmd = try image.readUInt32(at: innerOffset)
            let cmdSize = UInt64(try image.readUInt32(at: innerOffset + 4))
            guard cmdSize >= 8 else { break }
            if cmd == 0x19 { // LC_SEGMENT_64
                let rawName = try image.bytes(at: innerOffset + 8, count: 16)
                let segName = String(decoding: rawName.prefix { $0 != 0 }, as: UTF8.self)
                let fileOff = try image.readUInt64(at: innerOffset + 40)
                let fileSize = try image.readUInt64(at: innerOffset + 48)
                let initProt = try image.readUInt32(at: innerOffset + 60)
                if segName == "__TEXT_EXEC", (initProt & 4) != 0, fileSize > 0 {
                    ranges.append(fileOff..<(fileOff + fileSize))
                }
            }
            innerOffset += cmdSize
        }
        return ranges.isEmpty ? layout.executableFileRanges : ranges
    }

    /// Return the first candidate cave not targeted by any branch (or
    /// conditional branch when requested) or 8-byte chained pointer, scanning
    /// the image once instead of once per candidate.
    static func firstUnclaimedCave(
        in candidates: [Range<UInt64>],
        checkConditionalBranches: Bool = false,
        image: BinaryImage,
        layout: MachOLayout
    ) -> Range<UInt64>? {
        guard !candidates.isEmpty else { return nil }
        var minLower = UInt64.max
        var maxUpper: UInt64 = 0
        for range in candidates {
            if range.lowerBound < minLower { minLower = range.lowerBound }
            if range.upperBound > maxUpper { maxUpper = range.upperBound }
        }
        var claimed = Array(repeating: false, count: candidates.count)
        var remaining = candidates.count

        image.withRawBuffer { raw in
            let imageEnd = UInt64(raw.count)
            for seg in layout.executableSegments {
                if remaining == 0 { break }
                let upper = min(seg.fileRange.upperBound, imageEnd)
                guard upper > seg.fileRange.lowerBound, upper >= 4 else { continue }
                let last = Int(upper - 4)
                let vmDelta = seg.virtualAddress &- seg.fileOffset
                var offset = Int((seg.fileRange.lowerBound + 3) & ~UInt64(3))
                while offset <= last {
                    let instruction = UInt32(littleEndian: raw.loadUnaligned(
                        fromByteOffset: offset,
                        as: UInt32.self
                    ))
                    let isDirect = (instruction & 0xFC00_0000) == 0x1400_0000
                        || (instruction & 0xFC00_0000) == 0x9400_0000
                    let targetAddress: UInt64?
                    if isDirect {
                        targetAddress = ARM64.directBranchTarget(
                            instruction: instruction,
                            at: UInt64(offset) &+ vmDelta
                        )
                    } else if checkConditionalBranches {
                        targetAddress = ARM64.anyConditionalTarget(
                            instruction: instruction,
                            at: UInt64(offset) &+ vmDelta
                        )
                    } else {
                        targetAddress = nil
                    }
                    if let targetAddress,
                       let target = layout.fileOffset(forVirtualAddress: targetAddress),
                       target >= minLower, target < maxUpper
                    {
                        for index in candidates.indices where !claimed[index] && candidates[index].contains(target) {
                            claimed[index] = true
                            remaining -= 1
                        }
                        if remaining == 0 { break }
                    }
                    offset += 4
                }
            }

            if remaining > 0 {
                let lastPointer = raw.count >= 8 ? raw.count - 8 : -1
                var pointerOffset = 0
                while pointerOffset <= lastPointer {
                    let pointer = UInt64(littleEndian: raw.loadUnaligned(
                        fromByteOffset: pointerOffset,
                        as: UInt64.self
                    ))
                    if pointer >> 32 != 0 {
                        let target = UInt64(UInt32(truncatingIfNeeded: pointer))
                        if target >= minLower, target < maxUpper {
                            for index in candidates.indices where !claimed[index] && candidates[index].contains(target) {
                                claimed[index] = true
                                remaining -= 1
                            }
                            if remaining == 0 { break }
                        }
                    }
                    pointerOffset += 8
                }
            }
        }
        guard let index = claimed.firstIndex(of: false) else { return nil }
        return candidates[index]
    }

    static func isUnclaimedCave(
        _ reserved: Range<UInt64>,
        checkConditionalBranches: Bool = false,
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> Bool {
        firstUnclaimedCave(
            in: [reserved],
            checkConditionalBranches: checkConditionalBranches,
            image: image,
            layout: layout
        ) != nil
    }
}

/// The SEP failure-silencing records used by the normal-boot plan.
/// Diagnostic kernels intentionally omit these so an unhandled SEP failure can
/// still panic and leave a useful crash report.
///
/// Two of the 27 operations this plan was derived from are absent from
/// xnu-11417 - see `absent` - so that build emits seven records, not ten. The
/// absence is derived from the image being resolved, so a build that still has
/// the operation emits the ten-record plan it always did.
public struct KernelSEPSilenceResolver: Sendable {
    public static let name = "kernel-sep-silence"

    /// Methods measured absent from xnu-11417, by recorded pattern name.
    ///
    /// This is the list the resolver *checks*, not the list it skips: a name is
    /// treated as absent for one image only when both independent axes are
    /// empty on that image - the recorded 27 body matches nowhere and the
    /// operation's own handhold matches nowhere. On any build where the shape is
    /// present the member resolves and patches exactly as the 27 plan patched
    /// it, so the reference build cannot regress, and an absence is a property
    /// of the image rather than of this resolver. A handhold with no shape is
    /// still `invalidPatch`, the renamed-but-still-here refusal. The skipped
    /// members contribute no record, and every emitted record names the
    /// absences so a reader of the patch stream can see why the count is 7.
    ///
    /// Do not read this as "a shape that did not match". Forcing
    /// `_waitOSActiveGated` to return success would make every SEP waiter stop
    /// waiting, and inventing a reseed loop would patch an operation that is
    /// not here; both are plan changes, not derivations.
    static let absent: [String] = [
        KernelAKSResolver.didTimeout.name,
        KernelAKSResolver.prngReseed.name,
    ]

    public init() {}

    public func resolve(in image: BinaryImage) throws -> [PatchRecord] {
        let layout = try MachOLayout(image: image)
        let derived = try deriveAbsences(Self.absent, in: image, layout: layout)

        let absent = derived.absent
        let panicCheck = try member(KernelAKSResolver.sepPanicCheck, absent: absent, in: image, layout: layout)
        let powerNotification = try powerChangeNotification(in: image, layout: layout)
        let setPowerA = try member(
            KernelAKSResolver.setPowerA,
            then: [KernelAKSResolver.setPowerA12],
            absent: absent,
            in: image,
            layout: layout
        )
        let notifyActive = try member(
            KernelAKSResolver.notifyActive,
            then: [KernelAKSResolver.notifyActiveA12],
            absent: absent,
            in: image,
            layout: layout
        )
        let setPowerB = try member(KernelAKSResolver.setPowerB, absent: absent, in: image, layout: layout)
        let absenceEvidence = absent.isEmpty
            ? []
            : ["absent on this build, so not patched: \(absent.joined(separator: ", "))"]

        var patches: [PatchRecord] = []
        var entryMembers: [(String, UInt64?, String)] = [
            ("panic-check", panicCheck, "Return success from sepPanicCheck"),
        ]
        // The 27 plan patched `_didTimeout` between the other two entries. A
        // build that still has it gets the same two-record stub, in the same
        // place; a build without it emits nothing here and says so in evidence.
        if let didTimeout = derived.present[KernelAKSResolver.didTimeout.name] {
            entryMembers.append(("did-timeout", didTimeout, "Report that the SEP command did not time out"))
        }
        entryMembers.append(("power-notification", powerNotification, "Return success from the paging-off notification handler"))
        for case let (id, start?, summary) in entryMembers {
            patches.append(try wordPatch(
                id: "kernel.sep.\(id).result",
                offset: start,
                replacement: ARM64.movX0Zero,
                summary: summary,
                evidence: ["semantic SEP function entry resolved without a target offset"] + absenceEvidence,
                image: image
            ))
            patches.append(try wordPatch(
                id: "kernel.sep.\(id).return",
                offset: start + 4,
                replacement: ARM64.ret,
                summary: "Return the forced SEP result",
                evidence: ["paired entry-point stub"] + absenceEvidence,
                image: image
            ))
        }
        var nopMembers: [(String, UInt64?, String)] = [
            ("set-power-a", setPowerA, "Do not enter the first setPowerState SEP failure path"),
            ("notify-active", notifyActive, "Do not enter the notifyOSActiveGated SEP failure path"),
            ("set-power-b", setPowerB, "Do not enter the second setPowerState SEP failure path"),
        ]
        if let prngReseed = derived.present[KernelAKSResolver.prngReseed.name] {
            nopMembers.append(("prng-reseed", prngReseed, "Do not enter the PRNG reseed failure path"))
        }
        for case let (id, offset?, summary) in nopMembers {
            patches.append(try wordPatch(
                id: "kernel.sep.\(id)",
                offset: offset,
                replacement: ARM64.nop,
                summary: summary,
                evidence: ["unique relocation-masked local failure-path sequence"] + absenceEvidence,
                image: image
            ))
        }
        return patches
    }

    /// Resolve a plan member unless `absent` records this build does not have it.
    private func member(
        _ primary: MaskedInstructionPattern,
        then variants: [MaskedInstructionPattern] = [],
        absent: [String],
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> UInt64? {
        guard !absent.contains(primary.name) else { return nil }
        return try uniqueMatch(primary, then: variants, in: image, layout: layout)
    }

    /// Derive which recorded absences this image actually has.
    ///
    /// Two axes, because one is not enough. Axis (a) is the recorded 27 body,
    /// which alone is exactly the check that fails open: a body that drifted by
    /// one fixed word - a frame size is enough - matches no reference shape while
    /// the method is still live. Axis (b) is the operation's own handhold: the
    /// pre-index load form `_didTimeout` opens with, the method name itself, and
    /// for the reseed gate the two strings the arc logs.
    ///
    /// A shape hit means this build still implements the method, so the member is
    /// returned as present with its recorded offset and is patched exactly as the
    /// 27 plan patched it. A duplicated body stays `ambiguousCandidate`: two hits
    /// are never a licence to patch the first one. Otherwise a handhold hit is
    /// `invalidPatch` naming the family, the method and the first offset: the
    /// operation was renamed or re-spelled, not removed. Only both axes empty is
    /// an absence.
    ///
    /// This proves the recorded shape is not present and the recorded handhold is
    /// not present. It cannot prove a method that is renamed AND reshaped AND
    /// re-stringed: that one is invisible to both axes.
    func deriveAbsences(
        _ recorded: [String],
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> (absent: [String], present: [String: UInt64]) {
        var absent: [String] = []
        var present: [String: UInt64] = [:]
        for name in recorded {
            guard let reference = KernelAKSResolver.referenceShape(of: name) else {
                // Unreachable from the shipped list: it names only the two
                // methods whose 27 bodies are still recorded in this file. Kept
                // because the list is hand-written, and a name that no recorded
                // absence covers must never silently shrink the plan.
                throw PatchfinderError.invalidFixture(
                    "no recorded reference shape to derive absence of method \(name) for \(Self.name)"
                )
            }
            let shape: UInt64?
            do {
                shape = try reference.uniqueMatch(in: image, layout: layout)
            } catch PatchfinderError.noCandidate {
                shape = nil
            }
            if let hit = shape {
                present[name] = hit
                continue
            }
            for handhold in KernelAKSResolver.absenceHandholds[name] ?? [] {
                if let hit = try handhold.firstHit(in: image, layout: layout) {
                    throw PatchfinderError.invalidPatch(
                        id: Self.name,
                        reason: "\(name) is recorded absent but \(handhold.note) occurs at \(hit.hex)"
                    )
                }
            }
            absent.append(name)
        }
        return (absent, present)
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

/// Complete normal-boot SEP plan: 32 records on xnu-27, 29 on xnu-11417,
/// whichever the image itself supports.
public struct KernelSEPResolver: Sendable {
    public static let name = "kernel-sep"
    public init() {}

    public func resolve(in image: BinaryImage) throws -> [PatchRecord] {
        try KernelAKSResolver().resolve(in: image)
            + KernelSEPSilenceResolver().resolve(in: image)
    }
}

// MARK: - Relocation-masked semantic patterns

extension KernelAKSResolver {
    // PACIBSP; allocate 0x1a0-byte frame; save X28..X19 and FP/LR;
    // establish FP; MOV X21,X2; MOV X20,X1; MOV X22,X0.
    static let externalMethod = MaskedInstructionPattern(
        name: "AKSUserClient::externalMethod",
        values: [0xD503237F, 0xD10683FF, 0xA9146FFC, 0xA91567FA, 0xA9165FF8, 0xA91757F6, 0xA9184FF4, 0xA9197BFD, 0x910643FD, 0xAA0203F5, 0xAA0103F4, 0xAA0003F6],
        masks: Array(repeating: 0xFFFF_FFFF, count: 12)
    )

    // Unchanged from the 27 shape except for the stack frame: 11417 allocates
    // 0x190 and saves from 0x130, where the 27 build allocates 0x1a0 and saves
    // from 0x140. The three argument moves are identical.
    //
    // The selector-7 shim is unaffected by that drift: it overwrites the whole
    // prologue from +4, allocates no frame of its own, and every exit is a
    // RETAB taken against the entry stack pointer, so the recorded 0x1a0 frame
    // is never allocated nor unwound. Entry +0 stays PACIBSP.
    static let externalMethodA12 = MaskedInstructionPattern(
        name: "AKSUserClient::externalMethod (xnu-11417 / A12)",
        values: [
            0xD503_237F, // PACIBSP - preserved entry, the shim starts at +4
            0xD106_43FF, // SUB SP,SP,#0x190 - 27 uses #0x1a0
            0xA913_6FFC, // STP X28,X27,[SP,#0x130] - 27 uses #0x140
            0xA914_67FA, // STP X26,X25,[SP,#0x140] - 27 uses #0x150
            0xA915_5FF8, // STP X24,X23,[SP,#0x150] - 27 uses #0x160
            0xA916_57F6, // STP X22,X21,[SP,#0x160] - 27 uses #0x170
            0xA917_4FF4, // STP X20,X19,[SP,#0x170] - 27 uses #0x180
            0xA918_7BFD, // STP X29,X30,[SP,#0x180] - 27 uses #0x190
            0x9106_03FD, // ADD X29,SP,#0x180 - 27 uses #0x190
            0xAA02_03F5, // MOV X21,X2 - arguments pointer
            0xAA01_03F4, // MOV X20,X1 - selector
            0xAA00_03F6, // MOV X22,X0 - self
        ],
        masks: Array(repeating: 0xFFFF_FFFF, count: 12)
    )
}

private extension KernelAKSResolver {
    // Each value array below is a reference ARM64 instruction sequence. Branch
    // destinations and other build-dependent fields are cleared by the paired
    // mask array: a 1 bit must match, while a 0 bit is deliberately ignored.
    // Therefore the mask words are bitfields, not executable opcodes.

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

    // MARK: - xnu-11417 / A12 (iOS 18.7.12, 22H390) shapes
    //
    // Measured on kernelcache.release.iPhone11,2_4_6, SHA-256
    // 181893658858bf8a66d2bc60a54da70eb9f7324b1ddbd07295e178b0d9674782.
    // Each primary shape above has zero hits on that image; these variants are
    // tried only after the primary reports no candidate at all.

    // The first setPowerState gate. 11417 writes the state test as
    // CMP W8,#1; B.NE instead of the 27 build's TBZ W8,#0 (equivalent for a
    // 0/1 flag), and the two object fields moved 0xcc -> 0xc8 and
    // 0xa5a -> 0xa52, so the recorded 8-word shape cannot match.
    static let setPowerA12 = pattern(
        "AppleSEPManager::_setPowerState first failure gate (xnu-11417 / A12)",
        [
            0xB400_0000, // CBZ X0,<failure> - the word this plan NOPs
            0x3943_2268, // LDRB W8,[X19,#0xc8] - 27 reads #0xcc
            0x7100_051F, // CMP W8,#1 - 27 uses TBZ W8,#0
            0x5400_0001, // B.NE <past the two calls> - displacement relinked
            0xAA13_03E0, // MOV X0,X19 - self
            0x5287_5301, // MOV W1,#15000 - 15 s SEP timeout
            0x9400_0000, // BL <wait for SEP> - relinked
            0x9400_0000, // BL <second step> - relinked
            0x3969_4A68, // LDRB W8,[X19,#0xa52] - 27 reads #0xa5a
        ],
        [
            0xFF00_001F, 0xFFFF_FFFF, 0xFFFF_FFFF, 0xFF00_001F,
            0xFFFF_FFFF, 0xFFFF_FFFF, 0xFC00_0000, 0xFC00_0000, 0xFFFF_FFFF,
        ]
    )

    // The notifyOSActive gate. The 11417 site keeps the same five-word
    // "wait 15000, then confirm" core but tests a byte flag bit instead of
    // comparing a word field against 2: LDRB W8,[X20,#0x210]; TBNZ W8,#0.
    static let notifyActiveA12 = pattern(
        "AppleSEPManager::_notifyOSActiveGated failure gate (xnu-11417 / A12)",
        [
            0xB400_0000, // CBZ X0,<failure> - the word this plan NOPs
            0xAA14_03E0, // MOV X0,X20 - self
            0x5287_5301, // MOV W1,#15000 - 15 s SEP timeout
            0x9400_0000, // BL <wait for SEP> - relinked
            0x9400_0000, // BL <second step> - relinked
            0x3948_4288, // LDRB W8,[X20,#0x210] - 27 reads W8 at #0xc8
            0x3700_0008, // TBNZ W8,#0,<armed> - 27 uses CMP W8,#2; B.NE
        ],
        [
            0xFF00_001F, 0xFFFF_FFFF, 0xFFFF_FFFF, 0xFC00_0000,
            0xFC00_0000, 0xFFFF_FFFF, 0xFFF8_001F,
        ]
    )

    // The SEP call inside AKSUserClient::start. Located on 11417 through the
    // class's own vtable, not by proximity: AppleKeyStoreUserClient is the AKS
    // user client (its metaclass is constructed with the name
    // "AppleKeyStoreUserClient", classSize 0x118, and its allocator installs the
    // same vtable this pattern's containing function is a slot of).
    //
    //   name     "AppleKeyStoreUserClient" at file 0x547bf3 (corrected in
    //            Round 4: cited as 0x754bf3, which holds no such string)
    //   ctor     0x235fcf8..0x235fd38: ADRP+ADD -> 0xfffffff00a5f7270 (the
    //            metaclass storage), ADRP+ADD -> 0x547bf3 (the name),
    //            ADRP+LDR -> superclass, MOV W3,#0x118, BL <init>, then
    //            ADRP+ADD+ADD -> 0xfffffff007c5be40 (file 0xc57e40), PACDA,
    //            STR X16,[X0]. (Range corrected twice: Round 4 cited
    //            0x235fc60..0x235fd3c, whose thunk at 0x235fc80 resolves
    //            "AppleKeyStoreCommand" with W3 = 0x28 - a different class;
    //            the 0x235fd00 start missed the metaclass store at 0x235fcf8.)
    //            The ctor installs 0xc57e40, NOT 0xc57858: 0xc57858 is what
    //            the *allocator* installs at 0x23552e8, and that allocator
    //            table is the one whose slots are cited below.
    //   vtable   0xfffffff007c5b858 (file 0xc57858) - allocator-installed;
    //            this is the table the pattern's containing function is a slot
    //            of, so the slot numbers below index 0xc57858, not 0xc57e40
    //   slot 86  0xfffffff0093593c4  start (file 0x23553c4)
    //   slot 168 0xfffffff009363984  externalMethod (file 0x235f984)
    //
    // The block below is slot 86's endpoint-open path at 0xfffffff00935962c
    // (file 0x235562c). The 27 shape's words are reproduced verbatim except for
    // two measured changes: the flag bit moved 4 -> 3, and the register
    // allocation of the authenticated call moved X8/X16 -> X9/X17.
    static let aksStartCallA12 = pattern(
        "AKSUserClient::start SEP call (xnu-11417 / A12)",
        [
            0xD73F_0931, // BLRAA X9,X17 - authenticated indirect call; 27 uses X8,X16
            0x7941_E268, // LDRH W8,[X19,#0xf0] - 16-bit capability flags of this client
            0x3718_0008, // TBNZ W8,#3,<target> - 27 tests bit 4 (0x37200008); imm14 relinked
            0xF940_6E60, // LDR X0,[X19,#0xd8] - the SEP endpoint this function stored at +0xd8
            0xB400_0000, // CBZ X0,<target> - no endpoint, nothing to open
            0x9400_0000, // BL <target> - the SEP-dependent call this plan NOPs
            0x7941_E268, // LDRH W8,[X19,#0xf0] - reload the flags after the call
            0x321D_0109, // ORR W9,W8,#8 - 27 sets bit 4 (0x321c0109); bit 3 here
        ],
        [
            0xFFFF_FFFF, 0xFFFF_FFFF, 0xFFF8_001F, 0xFFFF_FFFF,
            0xFF00_001F, 0xFC00_0000, 0xFFFF_FFFF, 0xFFFF_FFFF,
        ]
    )

    static func pattern(_ name: String, _ values: [UInt32], _ masks: [UInt32]) -> MaskedInstructionPattern {
        MaskedInstructionPattern(name: name, values: values, masks: masks)
    }

    // MARK: - Recorded absences

    /// The 27 body recorded for a method this build does not implement.
    ///
    /// Returns nil for every other name, including the methods this resolver
    /// still patches: only a method this file records as absent has a reference
    /// shape, so an absent list that names a present method is a fixture error
    /// rather than a silently dropped patch.
    static func referenceShape(of name: String) -> MaskedInstructionPattern? {
        [didTimeout, prngReseed].first { $0.name == name }
    }

    /// The independent second witness for each recorded absence.
    static let absenceHandholds: [String: [SEPAbsenceHandhold]] = [
        didTimeout.name: [
            .word(0xB84DCD09, note: "the pre-index LDR W9,[X8,#0xdc]! the 27 body opens with"),
            .string("_didTimeout", note: "the method name"),
        ],
        prngReseed.name: [
            .string("failed to add entropy to kernel prng", note: "the reseed failure message"),
            .string("re-seeded prng with %u bytes", note: "the reseed success message"),
        ],
    ]
}

/// A second, independent witness that a recorded-absent operation is gone from
/// the build rather than merely re-spelled in the one shape the reference body
/// records.
///
/// Absence is proven by zero hits on both axes; the limit is that a method which
/// is renamed AND reshaped AND re-stringed leaves no witness on either.
enum SEPAbsenceHandhold {
    /// A complete instruction word, matched byte for byte anywhere in the image.
    case word(UInt32, note: String)
    /// A literal string that nothing references: no ADRP+ADD xref and no raw
    /// pointer to its address, so the message path is unreachable from code.
    case string(String, note: String)

    var note: String {
        switch self {
        case let .word(_, note):
            note
        case let .string(text, note):
            "\(note) \"\(text)\""
        }
    }

    func firstHit(in image: BinaryImage, layout: MachOLayout) throws -> UInt64? {
        switch self {
        case let .word(word, _):
            var bytes = word.littleEndian
            return image.findAll(withUnsafeBytes(of: &bytes) { Data($0) }).first
        case let .string(text, _):
            for hit in image.findAll(utf8: text) {
                guard let address = layout.virtualAddress(forFileOffset: hit) else { continue }
                if let reference = try layout.adrpAddReferences(toFileOffset: hit).first {
                    return reference.adrpOffset
                }
                var pointer = address.littleEndian
                if let slot = image.findAll(withUnsafeBytes(of: &pointer) { Data($0) }).first {
                    return slot
                }
            }
            return nil
        }
    }
}

/// Tries the iOS 27 shape first and accepts a measured xnu-11417 shape only
/// when the primary has no candidate anywhere in the image.
///
/// An ambiguous primary stays an error: a second match is never a licence to
/// narrow the search or to prefer a neighbouring variant. Only the zero-hit
/// case falls through, which is the case the variant exists for.
///
/// Internal rather than private so the gate itself is covered: the rule above
/// is otherwise only proven by inspection, because a resolver that aborts on
/// its first anchor can never exercise it end to end.
func uniqueMatch(
    _ primary: MaskedInstructionPattern,
    then variants: [MaskedInstructionPattern],
    in image: BinaryImage,
    layout: MachOLayout
) throws -> UInt64 {
    do {
        return try primary.uniqueMatch(in: image, layout: layout)
    } catch PatchfinderError.noCandidate {
        for variant in variants {
            do {
                return try variant.uniqueMatch(in: image, layout: layout)
            } catch PatchfinderError.noCandidate {
                continue
            }
        }
        throw PatchfinderError.noCandidate(
            ([primary] + variants).map(\.name).joined(separator: " or ")
        )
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
