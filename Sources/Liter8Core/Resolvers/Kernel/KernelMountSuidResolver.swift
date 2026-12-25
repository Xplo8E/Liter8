import Foundation

/// Clears XNU's unconditional `MNT_NOSUID` enforcement in `mount_common()` so
/// a privileged root remount (`mount -u -o suid ...`) can clear `MNT_NOSUID` on
/// `/private/var` while leaving `MNT_NOSUID` honored everywhere else.
///
/// ### Why `mount_common()` instead of `exec_check_permissions()`
///
/// On `22H390` (`xnu-11417.140.69.706.66~1`), `apfs.kext` does not pass
/// `MNT_NOSUID` (`0x8`) to `vfs_setflags()`, and `KernelSandboxCompatibilityResolver`
/// already stubs `mount_check_remount -> 0`. Instead, `mount_common()`
/// (`bsd/vfs/vfs_syscalls.c`) folds `MNT_NOSUID` into `mp->mnt_flag` via three
/// instructions shared by initial mounts and `MNT_UPDATE` remounts:
///
///   1. Caller flag mask drops bit 3 (`keepMask == (~clearMask) & ~0x8`, e.g.
///      `0x9270_04f6` instead of `0x9270_04fe` for `clearMask = 0x6d8f_fb01`),
///   2. `ORR Wd, Wn, #8` unconditionally sets `MNT_NOSUID` before `STR Wd, [xMp, #mnt_flag]`,
///   3. In the `TBZ Wflags, #0x1a` (`MNT_MULTILABEL = 0x0400_0000`) branch,
///      `MOVZ Wm, #8; MOVK Wm, #0x400, lsl #16` loads `0x0400_0008` and ORs it
///      into the pre-forced `Wn`, re-injecting `MNT_NOSUID` if `MNT_MULTILABEL` is set.
///
/// Restoring bit 3 in `keepMask` (`#0x4f6 -> #0x4fe`), replacing `ORR Wd, Wn, #8`
/// with `MOV Wd, Wn`, and replacing `MOVZ Wm, #8` with `MOVZ Wm, #0` lets root's
/// `mount -u -o suid /private/var` clear `MNT_NOSUID` (updating `statfs().f_flags`
/// as well), while preserving:
/// - `MNT_NOSUID` whenever a caller passes it (`keepMask` preserves bit 3),
/// - `uid != 0` enforcement (`MNT_NOSUID | MNT_NODEV` `0x18`),
/// - `MNT_SNAPSHOT` preservation (`MNT_IGNORE_OWNERSHIP | MNT_NODEV | MNT_NOSUID`), and
/// - `exec_check_permissions()` enforcement on every other `nosuid` mount.
///
/// Patching `exec_check_permissions()` directly would bypass `MNT_NOSUID` on all
/// mounts OS-wide (snapshots, `/dev`, `/private/preboot`, non-root mounts, DMGs)
/// and leave `statfs()` reporting `nosuid`.
public struct KernelMountSuidResolver: Sendable {
    public static let name = "kernel-mount-suid"
    public static let supportedSignatureVariant = "vfs-mount-common-nosuid-xnu11417-v1"
    public static let supportedPayloadVariant = "vfs-mount-common-allow-suid-v1"

    /// Unique embedded-XNU diagnostic string in `bsd/vfs/vfs_syscalls.c` `mount_common()`.
    private static let mountCommonAnchor = "mount_common(): mount of %s filesystem failed"

    /// `MNT_NOSUID` bit (`0x0000_0008`, bit 3) and `MNT_MULTILABEL` bit (`0x0400_0000`, bit 26).
    private static let mntNosuidMask: UInt32 = 0x8
    private static let mntMultilabelBit: UInt32 = 26
    private static let mntMultilabelUpperHalfImm: UInt32 = 0x400

    public init() {}

    /// Contributes `mount-suid` records to composite boot plans (`boot-jit`,
    /// `boot-sep`) only when the detected kernel profile explicitly opts in.
    public static func requiredRecords(in image: BinaryImage) throws -> [PatchRecord] {
        guard let profile = KernelResolverProfileRegistry.detect(in: image),
              let selected = profile.variants(for: name)
        else {
            return []
        }
        try validate(selected, profileID: profile.id)
        return try KernelMountSuidResolver().resolveUnchecked(in: image)
    }

    public func resolve(in image: BinaryImage) throws -> [PatchRecord] {
        // Standalone `resolve` probes unregistered or non-opted-in kernels so
        // new builds can be evaluated directly, while rejecting a profile that
        // explicitly names an unknown or unsupported signature/payload variant.
        if let profile = KernelResolverProfileRegistry.detect(in: image),
           let selected = profile.variants(for: Self.name)
        {
            try Self.validate(selected, profileID: profile.id)
        }
        return try resolveUnchecked(in: image)
    }

    private static func validate(
        _ selected: ResolverVariantProfile,
        profileID: String
    ) throws {
        guard selected.support == .supported,
              selected.signature == supportedSignatureVariant,
              selected.payload == supportedPayloadVariant
        else {
            throw PatchfinderError.unsupportedFirmwareProfile(
                resolver: name,
                profile: profileID,
                variant: selected.signature
            )
        }
    }

    private func resolveUnchecked(in image: BinaryImage) throws -> [PatchRecord] {
        let layout = try MachOLayout(image: image)
        let functionRange = try locateMountCommonFunction(in: image, layout: layout)

        var candidates: [Candidate] = []
        var offset = (functionRange.lowerBound + 3) & ~UInt64(3)
        while offset + 8 <= functionRange.upperBound {
            if let candidate = try matchFlagUpdateBlock(
                at: offset,
                functionRange: functionRange,
                in: image,
                layout: layout
            ) {
                candidates.append(candidate)
            }
            offset += 4
        }

        guard let match = candidates.only else {
            if candidates.isEmpty {
                throw PatchfinderError.noCandidate("mount_common MNT_NOSUID update block")
            }
            throw PatchfinderError.ambiguousCandidate(
                "mount_common MNT_NOSUID update block",
                offsets: candidates.map(\.forceOffset)
            )
        }

        return match.makePatchRecords()
    }

    // MARK: - Anchor & Function Localization

    private func locateMountCommonFunction(
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> Range<UInt64> {
        let hits = image.findAll(utf8: Self.mountCommonAnchor, nulTerminated: false)
        guard let substringOffset = hits.only else {
            if hits.isEmpty {
                throw PatchfinderError.missingAnchor(Self.mountCommonAnchor)
            }
            throw PatchfinderError.ambiguousAnchor(Self.mountCommonAnchor, count: hits.count)
        }

        let stringOffset = cStringStart(beforeOrAt: substringOffset, in: image)
        let refs = try layout.adrpAddReferences(toFileOffset: stringOffset)
        guard let ref = refs.only else {
            if refs.isEmpty {
                throw PatchfinderError.noCandidate("mount_common diagnostic xref")
            }
            throw PatchfinderError.ambiguousCandidate(
                "mount_common diagnostic xref",
                offsets: refs.map(\.adrpOffset)
            )
        }

        guard let segmentRange = layout.executableFileRanges.first(where: { $0.contains(ref.adrpOffset) }) else {
            throw PatchfinderError.noCandidate("mount_common executable segment")
        }

        // `mount_common()` is large (~0x1500+ bytes in release kernels); keep
        // the prologue walk bounded generously inside its containing segment.
        guard let entry = ARM64.functionStart(
            beforeOrAt: ref.adrpOffset,
            in: image,
            layout: layout,
            limit: 0x4000
        ) else {
            throw PatchfinderError.noCandidate("mount_common function prologue")
        }

        let nextEntry = ARM64.nextFunctionStart(
            after: ref.adrpOffset,
            in: image,
            layout: layout,
            limit: 0x1000
        )
        let lower = max(segmentRange.lowerBound, entry)
        let upper = min(segmentRange.upperBound, nextEntry)
        guard lower < upper else {
            throw PatchfinderError.noCandidate("mount_common function range")
        }
        return lower..<upper
    }

    private func cStringStart(beforeOrAt offset: UInt64, in image: BinaryImage) -> UInt64 {
        var cursor = offset
        while cursor > 0 {
            guard let prev = try? image.bytes(at: cursor - 1, count: 1), prev[0] != 0 else {
                return cursor
            }
            cursor -= 1
        }
        return 0
    }

    // MARK: - Semantic Flag-Update Block Matching

    private struct Candidate {
        let keepLowOffset: UInt64
        let keepLowWord: UInt32
        let forceOffset: UInt64
        let mergedReg: UInt32
        let forcedReg: UInt32
        let multilabelLowOffset: UInt64
        let multilabelLowWord: UInt32

        func makePatchRecords() -> [PatchRecord] {
            // 1. Restore bit 3 (0x8 = MNT_NOSUID) in MOVZ Wkeep, #imm16 so caller-
            //    requested `MNT_NOSUID` still propagates while `mount -u -o suid`
            //    clears it. Bit 3 of imm16 sits at bit (5 + 3) = 8 of MOVZ.
            let stockKeepLow = keepLowWord & ~(UInt32(1) << 8)
            let patchedKeepLow = keepLowWord | (UInt32(1) << 8)

            // 2. Replace `ORR Wforced, Wmerged, #8` (0x321d0000 | (Wn<<5) | Wd;
            //    32-bit bitmask immediate N=0, immr=29, imms=0 -> 0x8) with
            //    `MOV Wforced, Wmerged` (`ORR Wd, WZR, Wm`: 0x2a0003e0 | (Wm<<16) | Wd).
            let stockForceWord: UInt32 = 0x321D_0000 | (mergedReg << 5) | forcedReg
            let patchedForceWord: UInt32 = 0x2A00_03E0 | (mergedReg << 16) | forcedReg

            // 3. Clear bit 3 in the `MNT_MULTILABEL` constant low half `MOVZ Wm, #8`
            //    -> `MOVZ Wm, #0` (keep opcode 0x5280_0000 and destination reg [4:0]).
            let regBase = multilabelLowWord & 0xFFE0_001F
            let stockMultilabelLow = regBase | (Self.nosuidImm16Shift)
            let patchedMultilabelLow = regBase

            return [
                PatchRecord(
                    id: "kernel.mount-common.cmdflags-nosuid",
                    component: "kernelcache",
                    offset: keepLowOffset,
                    original: stockKeepLow,
                    replacement: patchedKeepLow,
                    summary: "Preserve caller MNT_NOSUID bit in mount_common cmdflags mask",
                    evidence: [
                        "mount_common MOVZ+MOVK keepMask preserves every ~clearMask bit except MNT_NOSUID (0x8)",
                        "restoring bit 3 lets mount -o nosuid stay nosuid while mount -u -o suid clears it",
                    ]
                ),
                PatchRecord(
                    id: "kernel.mount-common.force-nosuid",
                    component: "kernelcache",
                    offset: forceOffset,
                    original: stockForceWord,
                    replacement: patchedForceWord,
                    summary: "Stop forcing MNT_NOSUID on mount_common mnt_flag updates",
                    evidence: [
                        "ORR Wd, Wn, #8 writes directly to [xMp, #mnt_flag] immediately after clear/keep merge",
                        "replacing with MOV Wd, Wn leaves non-root uid!=0 and MNT_SNAPSHOT MNT_NOSUID guards intact",
                    ]
                ),
                PatchRecord(
                    id: "kernel.mount-common.multilabel-nosuid",
                    component: "kernelcache",
                    offset: multilabelLowOffset,
                    original: stockMultilabelLow,
                    replacement: patchedMultilabelLow,
                    summary: "Remove folded MNT_NOSUID from mount_common MNT_MULTILABEL branch",
                    evidence: [
                        "TBZ Wflags, #0x1a guards MOVZ Wm, #8 + MOVK Wm, #0x400, lsl #16 (0x04000008)",
                        "changing low half #8 -> #0 forms pure MNT_MULTILABEL (0x04000000) into [xMp, #mnt_flag]",
                    ]
                ),
            ]
        }

        private static let nosuidImm16Shift: UInt32 = 8 << 5
    }

    private func matchFlagUpdateBlock(
        at forceOffset: UInt64,
        functionRange: Range<UInt64>,
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> Candidate? {
        // Step 1: Match `ORR Wd, Wn, #8` (stock) or `MOV Wd, Wn` (already applied).
        let forceWord = try image.readUInt32(at: forceOffset)
        let isStock: Bool
        let forcedReg: UInt32
        let mergedReg: UInt32
        if let stock = Decoded.orrImm8(forceWord) {
            isStock = true
            forcedReg = stock.rd
            mergedReg = stock.rn
        } else if let mov = Decoded.movReg32(forceWord) {
            isStock = false
            forcedReg = mov.rd
            mergedReg = mov.rm
        } else {
            return nil
        }

        // Step 2: Immediately stored via `STR Wd, [xBase, #flagOff]` with a plausible
        // positive `mount.mnt_flag` offset (XNU puts `mnt_flag` >= 0x40).
        let strOffset = forceOffset + 4
        guard let str = Decoded.strImm32(try image.readUInt32(at: strOffset)),
              str.rt == forcedReg,
              str.byteOffset >= 0x40,
              str.byteOffset <= 0x200
        else {
            return nil
        }

        // Step 3: Find the preceding `ORR Wn, Wa, Wb` forming `mergedReg` right before
        // `forceOffset` (allow at most one intervening instruction if scheduled).
        let mergeSearchFloor = max(functionRange.lowerBound, forceOffset - min(forceOffset, 8))
        var mergeMatch: (offset: UInt64, ra: UInt32, rb: UInt32)?
        if forceOffset >= mergeSearchFloor + 4 {
            var cursor = forceOffset - 4
            while cursor >= mergeSearchFloor {
                let w = try image.readUInt32(at: cursor)
                if let orr = Decoded.orrReg32(w), orr.rd == mergedReg {
                    mergeMatch = (cursor, orr.rn, orr.rm)
                    break
                }
                if cursor == mergeSearchFloor { break }
                cursor -= 4
            }
        }
        guard let merge = mergeMatch else { return nil }

        // One operand of `ORR` is `clearOut` (mp->mnt_flag & clearMask), the other is
        // `maskedFlags` (flags & keepMask). Resolve both orders unambiguously.
        let operandOrders = [(clearOut: merge.ra, maskedOut: merge.rb),
                             (clearOut: merge.rb, maskedOut: merge.ra)]
        var resolvedPreDataflow: (keep: LoadedConstant32, flagsReg: UInt32)?
        for order in operandOrders {
            guard let masked = try matchMaskedFlagsAnd(
                destReg: order.maskedOut,
                before: merge.offset,
                floor: max(functionRange.lowerBound, merge.offset - min(merge.offset, 48)),
                in: image
            ) else {
                continue
            }
            guard let cleared = try matchClearedFlagsAnd(
                destReg: order.clearOut,
                baseReg: str.rn,
                flagOffset: str.byteOffset,
                before: merge.offset,
                floor: max(functionRange.lowerBound, merge.offset - min(merge.offset, 88)),
                in: image
            ) else {
                continue
            }

            let clearedBits = ~cleared.value
            // Clear mask must actually clear `MNT_NOSUID` (0x8).
            guard (clearedBits & Self.mntNosuidMask) == Self.mntNosuidMask else { continue }

            if isStock {
                guard (clearedBits ^ masked.keepMask.value) == Self.mntNosuidMask,
                      (masked.keepMask.value & Self.mntNosuidMask) == 0
                else { continue }
            } else {
                guard clearedBits == masked.keepMask.value else { continue }
            }

            resolvedPreDataflow = (masked.keepMask, masked.flagsReg)
            break
        }
        guard let pre = resolvedPreDataflow else { return nil }

        // Step 4: Match the trailing `TBZ Wflags, #0x1a, <skip>` (`MNT_MULTILABEL`),
        // verifying bit 26 test of the same `Wflags` register and either `0x0400_0008`
        // (stock) or `0x0400_0000` (already applied) stored to the same `[xBase, #flagOff]`.
        let tbzOffset = strOffset + 4
        guard tbzOffset + 16 <= functionRange.upperBound else { return nil }
        let tbzWord = try image.readUInt32(at: tbzOffset)
        guard let tbz = Decoded.tbz32(tbzWord),
              tbz.bit == Self.mntMultilabelBit,
              tbz.rt == pre.flagsReg,
              let tbzVA = layout.virtualAddress(forFileOffset: tbzOffset),
              let skipVA = ARM64.testBranchTarget(instruction: tbzWord, at: tbzVA),
              let skipOffset = layout.fileOffset(forVirtualAddress: skipVA),
              skipOffset > tbzOffset + 12,
              skipOffset <= min(functionRange.upperBound, tbzOffset + 64)
        else {
            return nil
        }

        guard let multi = try matchMultilabelStore(
            in: (tbzOffset + 4)..<skipOffset,
            mergedReg: mergedReg,
            baseReg: str.rn,
            flagOffset: str.byteOffset,
            expectedLowImm: isStock ? Self.mntNosuidMask : 0,
            image: image
        ) else {
            return nil
        }

        return Candidate(
            keepLowOffset: pre.keep.lowOffset,
            keepLowWord: pre.keep.lowWord,
            forceOffset: forceOffset,
            mergedReg: mergedReg,
            forcedReg: forcedReg,
            multilabelLowOffset: multi.lowOffset,
            multilabelLowWord: multi.lowWord
        )
    }

    private func matchMaskedFlagsAnd(
        destReg: UInt32,
        before limitOffset: UInt64,
        floor: UInt64,
        in image: BinaryImage
    ) throws -> (keepMask: LoadedConstant32, flagsReg: UInt32)? {
        guard limitOffset >= floor + 4 else { return nil }
        var cursor = limitOffset - 4
        while cursor >= floor {
            let w = try image.readUInt32(at: cursor)
            if let andOp = Decoded.andReg32(w), andOp.rd == destReg {
                // Either `rn` or `rm` holds the MOVZ+MOVK keepMask; the other is `Wflags`.
                if let keep = try findMovzMovk32(reg: andOp.rm, before: cursor, floor: floor, in: image) {
                    return (keep, andOp.rn)
                }
                if let keep = try findMovzMovk32(reg: andOp.rn, before: cursor, floor: floor, in: image) {
                    return (keep, andOp.rm)
                }
                return nil
            }
            // Abort if something else wrote `destReg` before the AND.
            if Decoded.destinationReg32(w) == destReg { return nil }
            if cursor == floor { break }
            cursor -= 4
        }
        return nil
    }

    private func matchClearedFlagsAnd(
        destReg: UInt32,
        baseReg: UInt32,
        flagOffset: UInt32,
        before limitOffset: UInt64,
        floor: UInt64,
        in image: BinaryImage
    ) throws -> LoadedConstant32? {
        let andFloor = max(floor, limitOffset - min(limitOffset, 48))
        guard limitOffset >= andFloor + 4 else { return nil }
        var cursor = limitOffset - 4
        while cursor >= andFloor {
            let w = try image.readUInt32(at: cursor)
            if let andOp = Decoded.andReg32(w), andOp.rd == destReg {
                let pairs = [(maskReg: andOp.rm, oldReg: andOp.rn),
                             (maskReg: andOp.rn, oldReg: andOp.rm)]
                for pair in pairs {
                    guard let clearMask = try findMovzMovk32(
                        reg: pair.maskReg,
                        before: cursor,
                        floor: floor,
                        in: image
                    ) else {
                        continue
                    }
                    if try hasPrecedingMountFlagLoad(
                        reg: pair.oldReg,
                        baseReg: baseReg,
                        flagOffset: flagOffset,
                        before: cursor,
                        floor: floor,
                        in: image
                    ) {
                        return clearMask
                    }
                }
                return nil
            }
            if Decoded.destinationReg32(w) == destReg { return nil }
            if cursor == andFloor { break }
            cursor -= 4
        }
        return nil
    }

    private func hasPrecedingMountFlagLoad(
        reg: UInt32,
        baseReg: UInt32,
        flagOffset: UInt32,
        before limitOffset: UInt64,
        floor: UInt64,
        in image: BinaryImage
    ) throws -> Bool {
        guard limitOffset >= floor + 4 else { return false }
        var cursor = limitOffset - 4
        while cursor >= floor {
            let w = try image.readUInt32(at: cursor)
            if let ldr = Decoded.ldrImm32(w),
               ldr.rt == reg,
               ldr.rn == baseReg,
               ldr.byteOffset == flagOffset
            {
                return true
            }
            // Allow an in-place flag tweak such as `orr wOld, wOld, #1` (`MNT_RDONLY`)
            // on the path from `ldr [xMp, #mnt_flag]`, while rejecting unrelated defs.
            if Decoded.destinationReg32(w) == reg && Decoded.orrImmBit32(w)?.rn != reg {
                return false
            }
            if cursor == floor { break }
            cursor -= 4
        }
        return false
    }

    private struct LoadedConstant32 {
        let lowOffset: UInt64
        let lowWord: UInt32
        let value: UInt32
    }

    private func findMovzMovk32(
        reg: UInt32,
        before limitOffset: UInt64,
        floor: UInt64,
        in image: BinaryImage
    ) throws -> LoadedConstant32? {
        guard limitOffset >= floor + 8 else { return nil }
        var highImm: UInt32?
        var cursor = limitOffset - 4
        while cursor >= floor {
            let w = try image.readUInt32(at: cursor)
            if let movk = Decoded.movkLsl16_32(w), movk.rd == reg {
                guard highImm == nil else { return nil }
                highImm = movk.imm16
            } else if let movz = Decoded.movzLsl0_32(w), movz.rd == reg {
                guard let highImm else { return nil }
                return LoadedConstant32(
                    lowOffset: cursor,
                    lowWord: w,
                    value: (highImm << 16) | movz.imm16
                )
            } else if Decoded.destinationReg32(w) == reg {
                return nil
            }
            if cursor == floor { break }
            cursor -= 4
        }
        return nil
    }

    private func matchMultilabelStore(
        in range: Range<UInt64>,
        mergedReg: UInt32,
        baseReg: UInt32,
        flagOffset: UInt32,
        expectedLowImm: UInt32,
        image: BinaryImage
    ) throws -> (lowOffset: UInt64, lowWord: UInt32)? {
        guard range.upperBound - range.lowerBound >= 16 else { return nil }
        var cursor = range.lowerBound
        while cursor + 16 <= range.upperBound {
            let w0 = try image.readUInt32(at: cursor)
            let w1 = try image.readUInt32(at: cursor + 4)
            let w2 = try image.readUInt32(at: cursor + 8)
            let w3 = try image.readUInt32(at: cursor + 12)
            if let movz = Decoded.movzLsl0_32(w0),
               movz.imm16 == expectedLowImm,
               let movk = Decoded.movkLsl16_32(w1),
               movk.rd == movz.rd,
               movk.imm16 == Self.mntMultilabelUpperHalfImm,
               let orr = Decoded.orrReg32(w2),
               ((orr.rn == mergedReg && orr.rm == movz.rd) || (orr.rn == movz.rd && orr.rm == mergedReg)),
               let str = Decoded.strImm32(w3),
               str.rt == orr.rd,
               str.rn == baseReg,
               str.byteOffset == flagOffset
            {
                return (cursor, w0)
            }
            cursor += 4
        }
        return nil
    }

    // MARK: - Minimal ARM64 Instruction Decoders

    private enum Decoded {
        /// `MOVZ Wd, #imm16, lsl #0`: `sf=0, opc=10, 100101, hw=00` -> `[31:21] == 0x294 (0x5280_0000)`.
        static func movzLsl0_32(_ word: UInt32) -> (rd: UInt32, imm16: UInt32)? {
            guard (word & 0xFFE0_0000) == 0x5280_0000 else { return nil }
            let rd = word & 0x1F
            guard rd < 31 else { return nil }
            return (rd, (word >> 5) & 0xFFFF)
        }

        /// `MOVK Wd, #imm16, lsl #16`: `sf=0, opc=11, 100101, hw=01` -> `[31:21] == 0x395 (0x72A0_0000)`.
        static func movkLsl16_32(_ word: UInt32) -> (rd: UInt32, imm16: UInt32)? {
            guard (word & 0xFFE0_0000) == 0x72A0_0000 else { return nil }
            let rd = word & 0x1F
            guard rd < 31 else { return nil }
            return (rd, (word >> 5) & 0xFFFF)
        }

        /// `AND Wd, Wn, Wm` (LSL #0): `sf=0, opc=00, 01010, shift=00, N=0, imm6=0`.
        static func andReg32(_ word: UInt32) -> (rd: UInt32, rn: UInt32, rm: UInt32)? {
            guard (word & 0xFFE0_FC00) == 0x0A00_0000 else { return nil }
            let rd = word & 0x1F
            let rn = (word >> 5) & 0x1F
            let rm = (word >> 16) & 0x1F
            guard rd < 31, rn < 31, rm < 31 else { return nil }
            return (rd, rn, rm)
        }

        /// `ORR Wd, Wn, Wm` (LSL #0, excludes `WZR` moves): `sf=0, opc=01, 01010, shift=00, N=0, imm6=0`.
        static func orrReg32(_ word: UInt32) -> (rd: UInt32, rn: UInt32, rm: UInt32)? {
            guard (word & 0xFFE0_FC00) == 0x2A00_0000 else { return nil }
            let rd = word & 0x1F
            let rn = (word >> 5) & 0x1F
            let rm = (word >> 16) & 0x1F
            guard rd < 31, rn < 31, rm < 31 else { return nil }
            return (rd, rn, rm)
        }

        /// `MOV Wd, Wm` encoded as `ORR Wd, WZR, Wm`: `0x2A00_03E0` with `Rn=31`.
        static func movReg32(_ word: UInt32) -> (rd: UInt32, rm: UInt32)? {
            guard (word & 0xFFE0_FFE0) == 0x2A00_03E0 else { return nil }
            let rd = word & 0x1F
            let rm = (word >> 16) & 0x1F
            guard rd < 31, rm < 31 else { return nil }
            return (rd, rm)
        }

        /// `ORR Wd, Wn, #8`: `sf=0, opc=01, 100100, N=0, immr=29 (0x1d), imms=0` -> `0x321D_0000`.
        static func orrImm8(_ word: UInt32) -> (rd: UInt32, rn: UInt32)? {
            guard (word & 0xFFFF_FC00) == 0x321D_0000 else { return nil }
            let rd = word & 0x1F
            let rn = (word >> 5) & 0x1F
            guard rd < 31, rn < 31 else { return nil }
            return (rd, rn)
        }

        /// Any 32-bit `ORR Wd, Wn, #<bitmask>`: `sf=0, opc=01, 100100, N=0`.
        static func orrImmBit32(_ word: UInt32) -> (rd: UInt32, rn: UInt32)? {
            guard (word & 0xFFC0_0000) == 0x3200_0000 else { return nil }
            let rd = word & 0x1F
            let rn = (word >> 5) & 0x1F
            guard rd < 31, rn < 31 else { return nil }
            return (rd, rn)
        }

        /// `LDR Wt, [Xn, #imm12*4]`: `size=10, 111, V=0, 01, opc=01`.
        static func ldrImm32(_ word: UInt32) -> (rt: UInt32, rn: UInt32, byteOffset: UInt32)? {
            guard (word & 0xFFC0_0000) == 0xB940_0000 else { return nil }
            let rt = word & 0x1F
            let rn = (word >> 5) & 0x1F
            let imm12 = (word >> 10) & 0xFFF
            guard rt < 31, rn < 31 else { return nil }
            return (rt, rn, imm12 * 4)
        }

        /// `STR Wt, [Xn, #imm12*4]`: `size=10, 111, V=0, 01, opc=00`.
        static func strImm32(_ word: UInt32) -> (rt: UInt32, rn: UInt32, byteOffset: UInt32)? {
            guard (word & 0xFFC0_0000) == 0xB900_0000 else { return nil }
            let rt = word & 0x1F
            let rn = (word >> 5) & 0x1F
            let imm12 = (word >> 10) & 0xFFF
            guard rt < 31, rn < 31 else { return nil }
            return (rt, rn, imm12 * 4)
        }

        /// `TBZ Wt, #bit, target`: `b5=0, 0110110` (`0x3600_0000`), `b40 = (word >> 19) & 0x1F`.
        static func tbz32(_ word: UInt32) -> (rt: UInt32, bit: UInt32)? {
            guard (word & 0xFF00_0000) == 0x3600_0000 else { return nil }
            let rt = word & 0x1F
            guard rt < 31 else { return nil }
            return (rt, (word >> 19) & 0x1F)
        }

        /// Best-effort destination register for GPR writes (`MOVZ/MOVK/AND/ORR/LDR`) to
        /// reject intervening clobbers without falsely triggering on stores/branches.
        static func destinationReg32(_ word: UInt32) -> UInt32? {
            if let d = movzLsl0_32(word) { return d.rd }
            if let d = movkLsl16_32(word) { return d.rd }
            if let d = andReg32(word) { return d.rd }
            if let d = orrReg32(word) { return d.rd }
            if let d = movReg32(word) { return d.rd }
            if let d = orrImmBit32(word) { return d.rd }
            if let d = ldrImm32(word) { return d.rt }
            return nil
        }
    }
}

private extension Collection {
    var only: Element? { count == 1 ? first : nil }
}
