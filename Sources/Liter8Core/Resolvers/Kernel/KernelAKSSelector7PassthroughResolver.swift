import Foundation

/// Pass-through lock/device-state shim for `--with-sep` boots.
///
/// The fork reports that `/chosen/ephemeral-storage=1` leaves System Keybag
/// slot 0 absent: selectors 7, 17 and 35 then return `kIOReturnNotFound` and
/// block MobileKeyBag/SpringBoard. This is not yet measured on n104ap 24C101.
///
/// This resolver keeps `AKSUserClient::start` untouched and branches from
/// `externalMethod + 4` (after `PACIBSP`) into the guarded `__KLD` executable
/// padding after the Sandbox, Valeria and tfp0 reservations. It handles only
/// `handle == 0` for:
/// - selector `7` (`aks_get_lock_state`): writes `0x04000006` (`noPin | beenUnlocked`)
/// - selectors `17` (`0x11`) & `35` (`0x23`) (`aks_get[_extended]_device_state`):
///   copies the 120-byte SEPOS DER state dictionary (`bh=0`, `sls=3`
///   [`kMobileKeyBagDisabled`], `ss=0x04000006`) into `arguments->structureOutput`
///   and sets `arguments->structureOutputSize = 120`.
///
/// Every other selector and every non-zero keybag handle executes the displaced
/// prologue instruction and branches back to the stock `externalMethod + 8`
/// path. Whether that path completes a SEPOS request on A13 needs device proof.
public struct KernelAKSSelector7PassthroughResolver: Sendable {
    public static let name = "kernel-aks-selector7-passthrough"
    static let pacibsp: UInt32 = 0xD503_237F
    private static let codeWordCount: Int = 53
    static let derByteCount: Int = 120
    private static let shimWordCount: UInt64 = UInt64(codeWordCount + derByteCount / 4)

    /// Exact 120-byte DER dictionary reported by the fork as captured from A12
    /// hardware SEPOS (`aks_get_device_state` / extended) on an unlocked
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
        let externalMethod = try KernelAKSResolver.externalMethodOffset(
            in: image, layout: layout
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

        let cave = try Self.resolveSharedKernelCave(
            branchSite: branchSite,
            resumeSite: resumeSite,
            in: image,
            layout: layout
        )
        let passthroughIndex = Self.codeWordCount - 2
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
        let sel7Index = 33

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

            // 15..32: stock selectors 17/35 require scalarOutputCount == 0
            // for both the implicit and explicit handle-0 forms. Copy the
            // 120-byte DER only after that guard and the inline-buffer checks.
            (0xB940_5048, "LDR W8,[X2,#0x50] - load scalarOutputCount"),
            (cbz(is64: false, nz: true, reg: 8, from: 16, to: passthroughIndex), "CBNZ W8,passthrough - stock selector 17/35 requires zero scalar outputs"),
            (0xF940_3448, "LDR X8,[X2,#0x68] - load structureOutputDescriptor"),
            (cbz(is64: true, nz: true, reg: 8, from: 18, to: passthroughIndex), "CBNZ X8,passthrough (inline buffer only)"),
            (0xF940_2C49, "LDR X9,[X2,#0x58] - load structureOutput"),
            (cbz(is64: true, nz: false, reg: 9, from: 20, to: passthroughIndex), "CBZ X9,passthrough"),
            (0xB940_6048, "LDR W8,[X2,#0x60] - load structureOutputSize"),
            (0x7101_E11F, "CMP W8,#120 - verify output capacity"),
            (bCond(3, from: 23, to: passthroughIndex), "B.LO passthrough"),
            (0xD280_0F08, "MOV X8,#120 - DER payload length"),
            (0xB900_6048, "STR W8,[X2,#0x60] - write actual structureOutputSize"),
            // 26: ADR X10, derBlob; the copy loop starts at 27.
            (adr(reg: 10, from: 26, to: derBlobIndex), "ADR X10,derBlob"),
            (0xF100_2108, "SUBS X8,X8,#8 - copy loop"),
            (0xF868_694B, "LDR X11,[X10,X8]"),
            (0xF828_692B, "STR X11,[X9,X8]"),
            (bCond(1, from: 30, to: 27), "B.NE loop"),
            (0xD280_0000, "MOV X0,#0 - return KERN_SUCCESS"),

            // 32: authenticated return for selectors 17 and 35.
            (0xD65F_0FFF, "RETAB - authenticated return for selector 17/35"),

            // 33..50: sel7 (aks_get_lock_state, handle 0 -> 0x04000006)
            (cbz(is64: true, nz: false, reg: 2, from: 33, to: passthroughIndex), "CBZ X2,passthrough"),
            (0xF940_1048, "LDR X8,[X2,#0x20] - load scalarInput"),
            (cbz(is64: true, nz: false, reg: 8, from: 35, to: passthroughIndex), "CBZ X8,passthrough"),
            (0xB940_2849, "LDR W9,[X2,#0x28] - load scalarInputCount"),
            (0x7100_053F, "CMP W9,#1"),
            (bCond(1, from: 38, to: passthroughIndex), "B.NE passthrough"),
            (0xF940_010A, "LDR X10,[X8] - load keybag handle"),
            (cbz(is64: true, nz: true, reg: 10, from: 40, to: passthroughIndex), "CBNZ X10,passthrough (handle 0 only)"),
            (0xF940_2449, "LDR X9,[X2,#0x48] - load scalarOutput"),
            (cbz(is64: true, nz: false, reg: 9, from: 42, to: passthroughIndex), "CBZ X9,passthrough"),
            (0xB940_5048, "LDR W8,[X2,#0x50] - load scalarOutputCount"),
            (0x7100_051F, "CMP W8,#1"),
            (bCond(1, from: 45, to: passthroughIndex), "B.NE passthrough"),
            (0x5280_00C8, "MOV W8,#6 - noPin | beenUnlocked low bits"),
            (0x72A0_8008, "MOVK W8,#0x0400,LSL#16 - 0x04000006 matching SEPOS"),
            (0xF900_0128, "STR X8,[X9] - write synthesized state for handle 0"),
            (0xD280_0000, "MOV X0,#0 - return KERN_SUCCESS"),
            (0xD65F_0FFF, "RETAB - authenticated return matching entry PACIBSP"),

            // 51..52: passthrough tail
            (displaced, "execute displaced externalMethod+4 prologue instruction"),
            (backToExternalMethod, "B externalMethod+8 - resume stock hardware SEPOS path"),
        ]
        precondition(shimWords.count == Self.codeWordCount)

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
                    "entry PACIBSP is preserved; non-zero handles and other selectors resume stock AKS",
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
                    "zero-filled kernel __KLD executable padding after Sandbox, Valeria and tfp0 reservations",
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

    /// The normal A13 kernel collection has a shared executable gap after the
    /// inner kernel's __KLD file bytes. Sandbox, Valeria and tfp0 reserve its
    /// first words, in that order. Resolve the predecessor from this image and
    /// reserve the SEP tail even when tfp0 is not selected in the boot plan.
    ///
    /// This is a host mapping check, not proof that the collection loader keeps
    /// the patched zero-fill tail intact on hardware.
    static func resolveSharedKernelCave(
        branchSite: UInt64,
        resumeSite: UInt64,
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> UInt64 {
        let predecessor = KernelSandboxResolver.cavePredecessor()
        let tail = try predecessor.uniqueMatch(in: image, layout: layout)
        let sandboxCave = tail + UInt64(predecessor.values.count * 4)
        let reservedWords = KernelSandboxResolver.shimTemplate.count
            + KernelValeriaResolver.registrationShimTemplate.count
            + KernelTFP0Resolver.shimWords
        let cave = sandboxCave + UInt64(reservedWords * 4)
        let end = cave + shimWordCount * 4
        let caveRange = cave..<end

        guard layout.segments.contains(where: {
            $0.name == "__TEXT_EXEC" && $0.isExecutable
                && $0.fileRange.lowerBound <= cave
                && $0.fileRange.upperBound >= end
        }),
        let caveVA = layout.virtualAddress(forFileOffset: cave),
        let endVA = layout.virtualAddress(forFileOffset: end - 1)
        else {
            throw PatchfinderError.noCandidate("file-backed top-level executable AKS cave")
        }
        try verifyKLDZeroFill(
            in: image,
            layout: layout,
            sandboxCave: sandboxCave,
            caveVA: caveVA,
            endVA: endVA
        )
        guard try image.bytes(at: cave, count: Int(shimWordCount * 4))
            .allSatisfy({ $0 == 0 }) else {
            throw PatchfinderError.noCandidate("zero-filled AKS cave after shared reservations")
        }
        try rejectDirectBranches(
            into: caveRange, named: "AKS live-SEP", layout: layout, excluding: branchSite
        )
        for offset in layout.executableOffsets(window: 4) where offset != branchSite {
            let instruction = try image.readUInt32(at: offset)
            if let sourceVA = layout.virtualAddress(forFileOffset: offset),
               let targetVA = ARM64.anyConditionalTarget(instruction: instruction, at: sourceVA),
               let target = layout.fileOffset(forVirtualAddress: targetVA),
               caveRange.contains(target) {
                throw PatchfinderError.invalidFixture(
                    "conditional branch at \(offset.hex) targets the proposed AKS cave"
                )
            }
        }
        try rejectChainedPointers(into: caveRange, named: "AKS live-SEP", image: image)
        _ = try encodeUnconditionalBranch(
            from: branchSite, to: cave, layout: layout, description: "AKS cave reachability"
        )
        _ = try encodeUnconditionalBranch(
            from: cave + UInt64((codeWordCount - 1) * 4),
            to: resumeSite,
            layout: layout,
            description: "AKS stock path reachability"
        )
        return cave
    }

    /// Check that the shared gap follows this image's normal kernel __KLD bytes,
    /// stays in the same aligned 4 KiB block as file-backed text, and is in the top-level RX
    /// mapping checked above. Reject a matching predecessor in PPL/kext code.
    private static func verifyKLDZeroFill(
        in image: BinaryImage,
        layout: MachOLayout,
        sandboxCave: UInt64,
        caveVA: UInt64,
        endVA: UInt64
    ) throws {
        let outerCommandCount = Int(try image.readUInt32(at: 16))
        var outerCursor: UInt64 = 32
        var kernelHeader: UInt64?
        for _ in 0..<outerCommandCount {
            let command = try image.readUInt32(at: outerCursor)
            let size = UInt64(try image.readUInt32(at: outerCursor + 4))
            guard size >= 8, size <= UInt64(image.count) - outerCursor else {
                throw PatchfinderError.invalidFixture("malformed fileset load command")
            }
            if command == 0x8000_0035, size >= 32 {
                let nameOffset = UInt64(try image.readUInt32(at: outerCursor + 24))
                if nameOffset < size {
                    let name = try image.bytes(
                        at: outerCursor + nameOffset, count: Int(size - nameOffset)
                    )
                    if String(decoding: name.prefix { $0 != 0 }, as: UTF8.self)
                        == "com.apple.kernel" {
                        guard kernelHeader == nil else {
                            throw PatchfinderError.invalidFixture("duplicate com.apple.kernel fileset entry")
                        }
                        kernelHeader = try image.readUInt64(at: outerCursor + 16)
                    }
                }
            }
            outerCursor += size
        }
        guard let kernelHeader,
              kernelHeader < UInt64(image.count),
              try image.readUInt32(at: kernelHeader) == MachOLayout.magic64
        else {
            throw PatchfinderError.noCandidate("normal kernel fileset entry")
        }

        let innerCommandCount = Int(try image.readUInt32(at: kernelHeader + 16))
        var innerCursor = kernelHeader + 32
        var kld: (
            fileStart: UInt64, fileEnd: UInt64,
            fileBackedEndVA: UInt64, vmStart: UInt64, vmEnd: UInt64
        )?
        for _ in 0..<innerCommandCount {
            let command = try image.readUInt32(at: innerCursor)
            let size = UInt64(try image.readUInt32(at: innerCursor + 4))
            guard size >= 8, size <= UInt64(image.count) - innerCursor else {
                throw PatchfinderError.invalidFixture("malformed inner kernel load command")
            }
            if command == MachOLayout.segment64, size >= 72 {
                let name = try image.bytes(at: innerCursor + 8, count: 16)
                if String(decoding: name.prefix { $0 != 0 }, as: UTF8.self) == "__KLD" {
                    guard kld == nil else {
                        throw PatchfinderError.invalidFixture("duplicate normal kernel __KLD segment")
                    }
                    let vmStart = try image.readUInt64(at: innerCursor + 24)
                    let vmSize = try image.readUInt64(at: innerCursor + 32)
                    let fileStart = try image.readUInt64(at: innerCursor + 40)
                    let fileSize = try image.readUInt64(at: innerCursor + 48)
                    let protection = try image.readUInt32(at: innerCursor + 60)
                    guard fileSize > 0, fileSize <= vmSize,
                          vmStart <= UInt64.max - vmSize,
                          fileStart <= UInt64.max - fileSize,
                          fileStart + fileSize <= UInt64(image.count),
                          protection & 4 != 0 else {
                        throw PatchfinderError.invalidFixture("invalid normal kernel __KLD segment")
                    }
                    kld = (
                        fileStart,
                        fileStart + fileSize,
                        vmStart + fileSize,
                        vmStart,
                        vmStart + vmSize
                    )
                }
            }
            innerCursor += size
        }
        guard let kld,
              kld.fileEnd == sandboxCave,
              layout.virtualAddress(forFileOffset: kld.fileStart) == kld.vmStart,
              caveVA >= kld.fileBackedEndVA,
              endVA < kld.vmEnd,
              (caveVA >> 12) == (endVA >> 12),
              (caveVA >> 12) == ((kld.fileBackedEndVA - 1) >> 12)
        else {
            throw PatchfinderError.noCandidate("normal kernel __KLD executable zero-fill tail")
        }
    }
}
