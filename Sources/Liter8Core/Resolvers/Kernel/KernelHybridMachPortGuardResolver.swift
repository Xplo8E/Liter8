import Foundation

/// Clears spurious kernel-forced Mach port immovability on labeled
/// `MPO_CONNECTION_PORT` (`!MPO_SERVICE_PORT`) user ports when booting an
/// iOS 27 (`24B156`) hybrid userland on `22H390` (`xnu-11417`).
///
/// ## Root Cause Summary
/// On `24B156`, `libxpc.dylib` constructs client/connection ports via
/// `mach_port_construct` with `MPO_CONNECTION_PORT` (`0x800`), deliberately
/// omitting `MPO_IMMOVABLE_RECEIVE` (`0x80`) in the `0x283f` path and sending /
/// copying connection port rights (`MOVE_SEND`, `MOVE_SEND_ONCE`, `COPY_SEND`).
/// In `24B156` XNU (`xnu-13432`), `MPO_CONNECTION_PORT` maps to an ordinary
/// movable descriptor unless `MPO_IMMOVABLE_RECEIVE` is requested, and send
/// immovability is tracked per-right (`IE_BITS_IMMOVABLE_SEND`).
///
/// By contrast, in `22H390` (`xnu-11417`), once `Sandbox.kext` registers the
/// `ipc_service_port_label` callback table, `mach_port_construct` attaches a
/// non-NULL `ip_splabel` to `MPO_CONNECTION_PORT` (`!MPO_SERVICE_PORT`) ports
/// and unconditionally stamps `ip_immovable_receive | ip_immovable_send`
/// (`0x60000`), while `ipc_right_copyout` unconditionally stamps
/// `ip_immovable_receive` (`0x20000`) on `!MPO_SERVICE_PORT` labeled receive
/// rights. Transferring those connection port rights triggers
/// `kGUARD_EXC_IMMOVABLE` (`namespace: 23, code: 0x2000_0020_0000_XXXX`).
///
/// ## Emitted Patches
/// 1. `kernel.hybrid-mach-port-guard.connection-port-construct`:
///    In `mach_port_construct`, replaces `orr w<scratch>, w<val>, #0x60000`
///    with `mov w<scratch>, w<val>` so `!MPO_SERVICE_PORT` labeled connection
///    ports do not forcibly acquire `0x60000` (`ip_immovable_receive |
///    ip_immovable_send`). Explicit `MPO_IMMOVABLE_RECEIVE` (`0x80`) is still
///    enforced by `mach_port_guard_locked`, and `MPO_SERVICE_PORT` (`0x400`),
///    `MPO_REPLY_PORT` (`0x1000`), `MPO_CONNECTION_PORT_WITH_PORT_ARRAY`, and
///    task/thread control kobject ports remain unchanged.
/// 2. `kernel.hybrid-mach-port-guard.connection-port-copyout`:
///    In `ipc_right_copyout`, replaces `orr w<flags>, w<flags>, #0x20000` with
///    `nop` on the `!MPO_SERVICE_PORT && ip_splabel != NULL` receive-right
///    copyout path while preserving the sibling `MPO_SERVICE_PORT` guard.
public struct KernelHybridMachPortGuardResolver: Sendable {
    public static let name = "kernel-hybrid-mach-port-guard"

    private static let constructPatchID = "kernel.hybrid-mach-port-guard.connection-port-construct"
    private static let copyoutPatchID = "kernel.hybrid-mach-port-guard.connection-port-copyout"

    public init() {}

    public func resolve(in image: BinaryImage) throws -> [PatchRecord] {
        let layout = try MachOLayout(image: image)
        let executableRanges = layout.executableFileRanges
        guard !executableRanges.isEmpty else {
            throw PatchfinderError.missingAnchor("executable text ranges")
        }

        let constructRecord = try resolveConnectionPortConstruct(
            in: image,
            executableRanges: executableRanges
        )
        let copyoutRecord = try resolveConnectionPortCopyout(
            in: image,
            executableRanges: executableRanges
        )
        return [constructRecord, copyoutRecord]
    }

    // MARK: - Patch 1: mach_port_construct (!MPO_SERVICE_PORT forced 0x60000)

    private struct ConstructMatch {
        let blockStart: UInt64
        let targetOffset: UInt64
        let valRegister: UInt32
        let scratchRegister: UInt32
        let portRegister: UInt32
        let originalWord: UInt32
        let replacementWord: UInt32
    }

    private func resolveConnectionPortConstruct(
        in image: BinaryImage,
        executableRanges: [Range<UInt64>]
    ) throws -> PatchRecord {
        // Match the 9-instruction service_port_defense_enabled / MPO_SERVICE_PORT
        // vs MPO_CONNECTION_PORT flag-enforcement sequence in `mach_port_construct`:
        //   +0x00: orr  wTmp, wOrig, #0x20000        (0x320F_0000 | (Rn << 5) | Rd)
        //   +0x04: ands wFlag, wFlagSrc, wVal, lsr #22 (0x6A40_5800 | (Rm << 16) | (Rn << 5) | Rd)
        //   +0x08: csel wVal, wTmp, wOrig, ne        (0x1A80_1000 | (regOrig << 16) | (regTmp << 5) | regVal)
        //   +0x0c: tbnz wFlag, #0, +0x8              (0x3700_0040 | regFlag) -> branches to +0x14
        //   +0x10: tbnz wVal, #0x16, +0x14           (0x37B0_00A0 | regVal)  -> skips store if MPO_SERVICE_PORT
        //   +0x14: [target] orr wScratch, wVal, #0x60000 (0x320F_0400 | (regVal << 5) | regScratch)
        //          or patched: mov wScratch, wVal    (0x2A00_03E0 | (regVal << 16) | regScratch)
        //   +0x18: tst  wVal, #0x400000              (0x720A_001F | (regVal << 5))
        //   +0x1c: csel wVal, wScratch, wVal, eq     (0x1A80_0000 | (regVal << 16) | (regScratch << 5) | regVal)
        //   +0x20: str  wVal, [xPort, #8]            (0xB900_0800 | (regPort << 5) | regVal)
        //
        // Replacing `orr wScratch, wVal, #0x60000` with `mov wScratch, wVal` preserves
        // both NZCV semantics for `tst` and `wVal` for `csel` without setting
        // `ip_immovable_receive | ip_immovable_send` (`0x60000`).
        var matches: [ConstructMatch] = []

        for range in executableRanges {
            let rangeEnd = min(range.upperBound, UInt64(image.count))
            var cursor = (range.lowerBound + 3) & ~UInt64(3)
            while cursor + 36 <= rangeEnd {
                if let match = try matchConstructBlock(at: cursor, in: image) {
                    matches.append(match)
                }
                cursor += 4
            }
        }

        guard !matches.isEmpty else {
            throw PatchfinderError.missingAnchor("mach_port_construct MPO_CONNECTION_PORT guard")
        }
        guard matches.count == 1 else {
            throw PatchfinderError.ambiguousAnchor(
                "mach_port_construct MPO_CONNECTION_PORT guard",
                count: matches.count
            )
        }

        let match = matches[0]
        return PatchRecord(
            id: Self.constructPatchID,
            component: "kernelcache",
            offset: match.targetOffset,
            original: match.originalWord,
            replacement: match.replacementWord,
            summary: "Stop mach_port_construct from forcing ip_immovable_receive|ip_immovable_send (0x60000) on !MPO_SERVICE_PORT labeled ports.",
            evidence: [
                "mach_port_construct guard block @ \(match.blockStart.hex)",
                "registers: wVal=w\(match.valRegister), wScratch=w\(match.scratchRegister), xPort=x\(match.portRegister)",
                "replaces orr wScratch, wVal, #0x60000 with mov wScratch, wVal",
            ]
        )
    }

    private func matchConstructBlock(at cursor: UInt64, in image: BinaryImage) throws -> ConstructMatch? {
        // +0x00: orr wTmp, wOrig, #0x20000 (sf=0, opc=01, 100100, N=0, immr=15, imms=0)
        let w0 = try image.readUInt32(at: cursor)
        guard (w0 & 0xFFFF_FC00) == 0x320F_0000 else { return nil }
        let regTmp = w0 & 0x1F
        let regOrig = (w0 >> 5) & 0x1F
        guard regTmp < 31, regOrig < 31, regTmp != regOrig else { return nil }

        // +0x04: ands wFlag, wFlagSrc, wVal, lsr #22 (sf=0, opc=11, 01010, shift=01, N=0, imm6=22)
        let w1 = try image.readUInt32(at: cursor + 4)
        guard (w1 & 0xFFE0_FC00) == 0x6A40_5800 else { return nil }
        let regFlag = w1 & 0x1F
        let regFlagSrc = (w1 >> 5) & 0x1F
        let regVal = (w1 >> 16) & 0x1F
        guard regFlag < 31,
              regFlagSrc < 31,
              regVal < 31,
              regFlag != regOrig,
              regFlag != regTmp,
              regFlag != regVal
        else { return nil }

        // +0x08: csel wVal, wTmp, wOrig, ne
        let w2 = try image.readUInt32(at: cursor + 8)
        guard w2 == (0x1A80_1000 | (regOrig << 16) | (regTmp << 5) | regVal) else { return nil }

        // +0x0c: tbnz wFlag, #0, +0x8 (imm14 = +2 instructions -> +0x14)
        let w3 = try image.readUInt32(at: cursor + 12)
        guard w3 == (0x3700_0040 | regFlag) else { return nil }

        // +0x10: tbnz wVal, #0x16, +0x14 (b40 = 22 = MPO_SERVICE_PORT, imm14 = +5 -> +0x24)
        let w4 = try image.readUInt32(at: cursor + 16)
        guard w4 == (0x37B0_00A0 | regVal) else { return nil }

        // +0x18: tst wVal, #0x400000 (ands wzr, wVal, #0x400000: immr=10, imms=0)
        let w6 = try image.readUInt32(at: cursor + 24)
        guard w6 == (0x720A_001F | (regVal << 5)) else { return nil }

        // +0x1c: csel wVal, wScratch, wVal, eq
        let w7 = try image.readUInt32(at: cursor + 28)
        guard (w7 & 0xFFFF_FC1F) == (0x1A80_0000 | (regVal << 16) | regVal) else { return nil }
        let regScratch = (w7 >> 5) & 0x1F
        guard regScratch < 31, regScratch != regVal else { return nil }

        // +0x14 (target): orr wScratch, wVal, #0x60000 (immr=15, imms=1) or mov wScratch, wVal
        let w5 = try image.readUInt32(at: cursor + 20)
        let originalWord: UInt32 = 0x320F_0400 | (regVal << 5) | regScratch
        let replacementWord: UInt32 = 0x2A00_03E0 | (regVal << 16) | regScratch
        guard w5 == originalWord || w5 == replacementWord else { return nil }

        // +0x20: str wVal, [xPort, #8] (32-bit unsigned STR, imm12=2)
        let w8 = try image.readUInt32(at: cursor + 32)
        guard (w8 & 0xFFFF_FC1F) == (0xB900_0800 | regVal) else { return nil }
        let regPort = (w8 >> 5) & 0x1F
        guard regPort < 31,
              regPort != regVal,
              regPort != regScratch,
              regPort != regFlag
        else { return nil }

        return ConstructMatch(
            blockStart: cursor,
            targetOffset: cursor + 20,
            valRegister: regVal,
            scratchRegister: regScratch,
            portRegister: regPort,
            originalWord: originalWord,
            replacementWord: replacementWord
        )
    }

    // MARK: - Patch 2: ipc_right_copyout (!MPO_SERVICE_PORT forced 0x20000)

    private struct CopyoutMatch {
        let blockStart: UInt64
        let targetOffset: UInt64
        let skipTarget: UInt64
        let doneTarget: UInt64
        let flagsRegister: UInt32
        let portRegister: UInt32
        let ptrRegister: UInt32
        let originalWord: UInt32
    }

    private func resolveConnectionPortCopyout(
        in image: BinaryImage,
        executableRanges: [Range<UInt64>]
    ) throws -> PatchRecord {
        // Match the unique `ip_splabel` immovable-receive block inside `ipc_right_copyout`:
        //   +0x00: ldr  wTmp0, [xPort]               (0xB940_0000 | (regPort << 5) | regTmp0)
        //   +0x04: and  wTmp1, wTmp0, #0x400         (0x1216_0000 | (regTmp0 << 5) | regTmp1)
        //   +0x08: ldr  wFlags, [xPort, #8]          (0xB940_0800 | (regPort << 5) | regFlags)
        //   +0x0c: and  wTmp2, wFlags, #0x400000     (0x120A_0000 | (regFlags << 5) | regTmp2)
        //   +0x10: orr  wComb, wTmp1, wTmp2          (0x2A00_0000 | ...)
        //   +0x14: cbnz wComb, skipTarget            (0x3500_0000 | regComb)
        //   +0x18: ldr  xPtr, [xPort, #0x88]         (0xF940_4400 | (regPort << 5) | regPtr)
        //   ... (PAC auth / null checks, variable length) ...
        //   target - 4: cbz  xPtr, done              (0xB400_0000 | regPtr)
        //   target:     orr  wFlags, wFlags, #0x20000 (0x320F_0000 | (regFlags << 5) | regFlags) or nop
        //   target + 4: str  wFlags, [xPort, #8]     (0xB900_0800 | (regPort << 5) | regFlags)
        //   target + 8: b    done                    (0x1400_0000)
        //   skipTarget: tbz  wFlags, #0x16, done     (0x36B0_0000 | regFlags)
        //
        // Replacing `orr wFlags, wFlags, #0x20000` with `nop` leaves `wFlags`
        // unmodified when writing `[xPort, #8]` while preserving control flow
        // and leaving the sibling `MPO_SERVICE_PORT` path at `skipTarget` intact.
        var matches: [CopyoutMatch] = []

        for range in executableRanges {
            let rangeEnd = min(range.upperBound, UInt64(image.count))
            var cursor = (range.lowerBound + 3) & ~UInt64(3)
            while cursor + 0x2C <= rangeEnd {
                if let match = try matchCopyoutBlock(at: cursor, rangeEnd: rangeEnd, in: image) {
                    matches.append(match)
                }
                cursor += 4
            }
        }

        guard !matches.isEmpty else {
            throw PatchfinderError.missingAnchor("ipc_right_copyout !MPO_SERVICE_PORT splabel guard")
        }
        guard matches.count == 1 else {
            throw PatchfinderError.ambiguousAnchor(
                "ipc_right_copyout !MPO_SERVICE_PORT splabel guard",
                count: matches.count
            )
        }

        let match = matches[0]
        return PatchRecord(
            id: Self.copyoutPatchID,
            component: "kernelcache",
            offset: match.targetOffset,
            original: match.originalWord,
            replacement: ARM64.nop,
            summary: "Stop ipc_right_copyout from forcing ip_immovable_receive (0x20000) on !MPO_SERVICE_PORT labeled receive rights.",
            evidence: [
                "ipc_right_copyout splabel block @ \(match.blockStart.hex) (skipTarget=\(match.skipTarget.hex), done=\(match.doneTarget.hex))",
                "registers: wFlags=w\(match.flagsRegister), xPort=x\(match.portRegister), xPtr=x\(match.ptrRegister)",
                "replaces orr wFlags, wFlags, #0x20000 with nop",
            ]
        )
    }

    private func matchCopyoutBlock(
        at cursor: UInt64,
        rangeEnd: UInt64,
        in image: BinaryImage
    ) throws -> CopyoutMatch? {
        // +0x00: ldr wTmp0, [xPort]
        let w0 = try image.readUInt32(at: cursor)
        guard (w0 & 0xFFFF_FC00) == 0xB940_0000 else { return nil }
        let regTmp0 = w0 & 0x1F
        let regPort = (w0 >> 5) & 0x1F
        guard regTmp0 < 31, regPort < 31, regTmp0 != regPort else { return nil }

        // +0x04: and wTmp1, wTmp0, #0x400 (immr=22, imms=0)
        let w1 = try image.readUInt32(at: cursor + 4)
        guard (w1 & 0xFFFF_FFE0) == (0x1216_0000 | (regTmp0 << 5)) else { return nil }
        let regTmp1 = w1 & 0x1F
        guard regTmp1 < 31, regTmp1 != regPort else { return nil }

        // +0x08: ldr wFlags, [xPort, #8]
        let w2 = try image.readUInt32(at: cursor + 8)
        guard (w2 & 0xFFFF_FFE0) == (0xB940_0800 | (regPort << 5)) else { return nil }
        let regFlags = w2 & 0x1F
        guard regFlags < 31, regFlags != regPort, regFlags != regTmp1 else { return nil }

        // +0x0c: and wTmp2, wFlags, #0x400000 (immr=10, imms=0)
        let w3 = try image.readUInt32(at: cursor + 12)
        guard (w3 & 0xFFFF_FFE0) == (0x120A_0000 | (regFlags << 5)) else { return nil }
        let regTmp2 = w3 & 0x1F
        guard regTmp2 < 31, regTmp2 != regPort, regTmp2 != regFlags else { return nil }

        // +0x10: orr wComb, wTmp1, wTmp2 (operand order may commute)
        let w4 = try image.readUInt32(at: cursor + 16)
        let orrA: UInt32 = 0x2A00_0000 | (regTmp2 << 16) | (regTmp1 << 5)
        let orrB: UInt32 = 0x2A00_0000 | (regTmp1 << 16) | (regTmp2 << 5)
        guard (w4 & 0xFFFF_FFE0) == orrA || (w4 & 0xFFFF_FFE0) == orrB else { return nil }
        let regComb = w4 & 0x1F
        guard regComb < 31, regComb != regPort, regComb != regFlags else { return nil }

        // +0x14: cbnz wComb, skipTarget
        let w5 = try image.readUInt32(at: cursor + 20)
        guard (w5 & 0xFF00_001F) == (0x3500_0000 | regComb),
              let skipTarget = ARM64.conditionalTarget(instruction: w5, at: cursor + 20),
              skipTarget.isMultiple(of: 4),
              skipTarget >= cursor + 0x2C,
              skipTarget - cursor <= 0x100,
              skipTarget + 4 <= rangeEnd
        else { return nil }

        // +0x18: ldr xPtr, [xPort, #0x88] (64-bit unsigned LDR, imm12 = 0x11)
        let w6 = try image.readUInt32(at: cursor + 24)
        guard (w6 & 0xFFFF_FFE0) == (0xF940_4400 | (regPort << 5)) else { return nil }
        let regPtr = w6 & 0x1F
        guard regPtr < 31, regPtr != regPort, regPtr != regFlags else { return nil }

        // Anchor tail at skipTarget:
        //   target - 4: cbz xPtr, done
        //   target:     orr wFlags, wFlags, #0x20000  |  nop
        //   target + 4: str wFlags, [xPort, #8]
        //   target + 8: b   done
        //   skipTarget: tbz wFlags, #0x16, done
        let target = skipTarget - 12
        let wtPrev = try image.readUInt32(at: target - 4)
        guard (wtPrev & 0xFF00_001F) == (0xB400_0000 | regPtr),
              let cbzTarget = ARM64.conditionalTarget(instruction: wtPrev, at: target - 4)
        else { return nil }

        let wt = try image.readUInt32(at: target)
        let originalWord: UInt32 = 0x320F_0000 | (regFlags << 5) | regFlags
        guard wt == originalWord || wt == ARM64.nop else { return nil }

        let wtNext = try image.readUInt32(at: target + 4)
        guard wtNext == (0xB900_0800 | (regPort << 5) | regFlags) else { return nil }

        let wtBranch = try image.readUInt32(at: target + 8)
        guard (wtBranch & 0xFC00_0000) == 0x1400_0000,
              let branchTarget = ARM64.directBranchTarget(instruction: wtBranch, at: target + 8)
        else { return nil }

        let ws0 = try image.readUInt32(at: skipTarget)
        guard (ws0 & 0xFFF8_001F) == (0x36B0_0000 | regFlags),
              let tbzTarget = ARM64.testBranchTarget(instruction: ws0, at: skipTarget)
        else { return nil }

        guard branchTarget > skipTarget,
              tbzTarget == branchTarget,
              cbzTarget == branchTarget || cbzTarget == skipTarget
        else { return nil }

        return CopyoutMatch(
            blockStart: cursor,
            targetOffset: target,
            skipTarget: skipTarget,
            doneTarget: branchTarget,
            flagsRegister: regFlags,
            portRegister: regPort,
            ptrRegister: regPtr,
            originalWord: originalWord
        )
    }
}
