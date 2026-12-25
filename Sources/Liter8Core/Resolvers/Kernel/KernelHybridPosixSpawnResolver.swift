import Foundation

/// Relaxes `posix_spawn`'s `psa_dataless_iopolicy` (`[px_sa + 0x98]`) upper-bound
/// check in `22H390` XNU so iOS 27 (`24B156`) userland callers of
/// `posix_spawnattr_setdataless_iopolicy_np` do not fail with `EINVAL (0x16)`.
///
/// ## Observed `22H390` vs `24B156` Binary Evidence
/// - `24B156` `launchd(proxyless)` (`0x1000146d0`, `0x1000146f0`) calls
///   `posix_spawnattr_setdataless_iopolicy_np` for every UIKit app spawn
///   (`/Applications/Preferences.app`, `/Applications/Spotlight.app`, etc.).
/// - On `24B156` `libsystem_kernel.dylib`, `posix_spawnattr_setdataless_iopolicy_np`
///   encodes the policy with bit 2 set (`0x04 | policy`, e.g. `4` or `5`) in
///   `[px_sa + 0x98]`, whereas `22H390` XNU `posix_spawn` only accepts `0..2`:
///   ```arm64
///   0x01310058: ldr    w8, [x8, #0x98]     ; psa_dataless_iopolicy
///   0x0131005c: cmp    w8, #0x2            ; iOS 18 upper bound (0..2)
///   0x01310060: b.hi   0x1310088           ; -> mov w28, #0x16 (EINVAL)
///   0x01310064: add    x8, x19, #0x616     ; &p->p_vfs_iopolicy
///   0x01310068: mov    w9, #0x4            ; P_VFS_IOPOLICY_MATERIALIZE_DATALESS_FILES
///   0x0131006c: b.ne   0x13105e4           ; != 2 -> ldclrh w9, w8, [x8]; b resume
///   0x01310070: ldseth w9, w8, [x8]        ; == 2 -> set bit 0x4
///   0x01310074: b      0x130fe34           ; resume posix_spawn
///   ```
/// - Replacing `b.hi <errTarget>` with `nop` (`0xD503201F`) preserves exact
///   `== 2` (`ldseth`) and `0/1` (`ldclrh`) semantics while routing iOS 27's
///   extended values (`>= 4`) through the safe `ldclrh` clear path instead of
///   aborting app spawns with `EINVAL (0x16)`.
///
/// ## Semantic Resolution Strategy (Zero Hardcoded Offsets)
/// Scans all executable text ranges for the unique 8-instruction sequence:
/// 1. `ldr wA, [xA, #0x98]` (32-bit unsigned-offset load from offset `0x98`, `Rd == Rn`)
/// 2. `cmp wA, #0x2` (`subs wzr, wA, #2`)
/// 3. `b.hi <errTarget>` (clean) where `<errTarget>` sets `EINVAL` (`mov wErr, #0x16`)
///    within 2 instructions, OR `nop` (`0xD503201F`, already applied) with a matching
///    `mov wZero, #0; mov wErr, #0x16` error block nearby
/// 4. `add xA, xProc, #imm` (`Rd == A`, `Rn != A`)
/// 5. `mov wM, #0x4` (`movz wM, #4`)
/// 6. `b.ne <clearTarget>` where `<clearTarget>` executes `ldclrh wM, wA, [xA]`
///    followed by `b <resumeTarget>`
/// 7. `ldseth wM, wA, [xA]`
/// 8. `b <resumeTarget>` targeting the exact same `<resumeTarget>` as `<clearTarget> + 4`.
public struct KernelHybridPosixSpawnResolver: Sendable {
    public static let name = "kernel-hybrid-posix-spawn"

    private static let allowExtendedDatalessIOPolicyID =
        "kernel.hybrid-posix-spawn.allow-extended-dataless-iopolicy"

    private static let nopWord: UInt32 = 0xD503_201F

    public init() {}

    public func resolve(in image: BinaryImage) throws -> [PatchRecord] {
        let layout = try MachOLayout(image: image)
        guard !layout.executableFileRanges.isEmpty else {
            throw PatchfinderError.missingAnchor("executable text ranges")
        }

        var candidates: [Site] = []
        for range in layout.executableFileRanges {
            guard range.upperBound >= range.lowerBound + 32 else { continue }
            var cursor = range.lowerBound
            let end = range.upperBound - 32
            while cursor <= end {
                if let site = try matchSite(at: cursor, in: image) {
                    candidates.append(site)
                }
                cursor += 4
            }
        }

        guard !candidates.isEmpty else {
            throw PatchfinderError.noCandidate(
                "posix_spawn psa_dataless_iopolicy upper-bound check"
            )
        }
        guard candidates.count == 1, let chosen = candidates.first else {
            throw PatchfinderError.ambiguousCandidate(
                Self.allowExtendedDatalessIOPolicyID,
                offsets: candidates.map(\.branchOffset)
            )
        }

        return [
            PatchRecord(
                id: Self.allowExtendedDatalessIOPolicyID,
                component: "kernelcache",
                offset: chosen.branchOffset,
                original: chosen.originalWord,
                replacement: Self.nopWord,
                summary: "Allow extended iOS 27 psa_dataless_iopolicy values in 22H390 posix_spawn without EINVAL",
                evidence: [
                    "site=\(chosen.siteOffset.hex)",
                    "branch=\(chosen.branchOffset.hex)",
                    "errTarget=\(chosen.errTarget.hex)",
                    "clearTarget=\(chosen.clearTarget.hex)",
                    "resumeTarget=\(chosen.resumeTarget.hex)",
                ]
            ),
        ]
    }

    // MARK: - Pattern Matching

    private struct Site {
        let siteOffset: UInt64
        let branchOffset: UInt64
        let errTarget: UInt64
        let clearTarget: UInt64
        let resumeTarget: UInt64
        let originalWord: UInt32
    }

    private func matchSite(at offset: UInt64, in image: BinaryImage) throws -> Site? {
        // 0: `ldr wA, [xA, #0x98]`
        //    LDR (unsigned offset, 32-bit): 1011 1001 01 imm12 Rn Rt
        //    imm12 = 0x98 / 4 = 0x26 -> bits [21:10] = 0x026 << 10 = 0x0000_9800
        let w0 = try image.readUInt32(at: offset)
        guard (w0 & 0xFFFF_FC00) == 0xB940_9800 else { return nil }
        let regA = w0 & 0x1F
        let rn0 = (w0 >> 5) & 0x1F
        guard regA == rn0, regA < 31 else { return nil }

        // 1: `cmp wA, #0x2` (`subs wzr, wA, #2`)
        //    0111 0001 00 000000000010 Rn 11111 = 0x7100_081F | (regA << 5)
        let w1 = try image.readUInt32(at: offset + 4)
        guard w1 == (0x7100_081F | (regA << 5)) else { return nil }

        // 3: `add xA, xProc, #imm` (64-bit ADD immediate, shift 0, Rd == regA, Rn != regA)
        let w3 = try image.readUInt32(at: offset + 12)
        guard (w3 & 0xFF80_0000) == 0x9100_0000,
              (w3 & 0x1F) == regA,
              ((w3 >> 5) & 0x1F) != regA
        else {
            return nil
        }

        // 4: `mov wM, #0x4` (`movz wM, #4` = 0x5280_0080 | regM)
        let w4 = try image.readUInt32(at: offset + 16)
        guard (w4 & 0xFFFF_FFE0) == 0x5280_0080 else { return nil }
        let regM = w4 & 0x1F
        guard regM < 31, regM != regA else { return nil }

        // 5: `b.ne <clearTarget>` (cond == 0x1)
        let w5 = try image.readUInt32(at: offset + 20)
        guard (w5 & 0xFF00_001F) == 0x5400_0001,
              let clearTarget = ARM64.conditionalTarget(instruction: w5, at: offset + 20)
        else {
            return nil
        }

        // 6: `ldseth wM, wA, [xA]`
        //    LDSETH (16-bit atomic bit-set, non-acquire/release):
        //    0111 1000 001 Rm 0 011 00 Rn Rt = 0x7820_3000 | (regM << 16) | (regA << 5) | regA
        let w6 = try image.readUInt32(at: offset + 24)
        let expectedLdset = 0x7820_3000 | (regM << 16) | (regA << 5) | regA
        guard w6 == expectedLdset else { return nil }

        // 7: `b <resumeTarget>`
        let w7 = try image.readUInt32(at: offset + 28)
        guard let resumeTarget = ARM64.directBranchTarget(instruction: w7, at: offset + 28) else {
            return nil
        }

        // Verify `<clearTarget>`: `ldclrh wM, wA, [xA]` followed by `b <resumeTarget>`.
        // LDCLRH (16-bit atomic bit-clear, non-acquire/release):
        // 0111 1000 001 Rm 0 001 00 Rn Rt = 0x7820_1000 | (regM << 16) | (regA << 5) | regA
        guard clearTarget + 8 <= UInt64(image.count) else { return nil }
        let clearW0 = try image.readUInt32(at: clearTarget)
        let clearW1 = try image.readUInt32(at: clearTarget + 4)
        let expectedLdclr = 0x7820_1000 | (regM << 16) | (regA << 5) | regA
        guard clearW0 == expectedLdclr,
              ARM64.directBranchTarget(instruction: clearW1, at: clearTarget + 4) == resumeTarget
        else {
            return nil
        }

        // 2: `b.hi <errTarget>` (cond == 0x8) or already-applied `nop` (0xD503201F).
        let branchOffset = offset + 8
        let w2 = try image.readUInt32(at: branchOffset)
        if (w2 & 0xFF00_001F) == 0x5400_0008,
           let errTarget = ARM64.conditionalTarget(instruction: w2, at: branchOffset),
           try blockSetsEINVAL(at: errTarget, in: image)
        {
            return Site(
                siteOffset: offset,
                branchOffset: branchOffset,
                errTarget: errTarget,
                clearTarget: clearTarget,
                resumeTarget: resumeTarget,
                originalWord: w2
            )
        }

        if w2 == Self.nopWord,
           let errTarget = try findNearbyEINVALBlock(after: offset + 32, in: image),
           let reconstructed = encodeBHi(at: branchOffset, target: errTarget)
        {
            return Site(
                siteOffset: offset,
                branchOffset: branchOffset,
                errTarget: errTarget,
                clearTarget: clearTarget,
                resumeTarget: resumeTarget,
                originalWord: reconstructed
            )
        }

        return nil
    }

    private func blockSetsEINVAL(at offset: UInt64, in image: BinaryImage) throws -> Bool {
        guard offset + 8 <= UInt64(image.count) else { return false }
        for i in 0..<2 {
            let w = try image.readUInt32(at: offset + UInt64(i * 4))
            // `mov wErr, #0x16` (`movz wErr, #22` = 0x5280_02C0 | reg)
            if (w & 0xFFFF_FFE0) == 0x5280_02C0 {
                return true
            }
        }
        return false
    }

    private func findNearbyEINVALBlock(after start: UInt64, in image: BinaryImage) throws -> UInt64? {
        let limit = min(start + 0x40, UInt64(image.count))
        var scan = start
        var matches: [UInt64] = []
        while scan + 8 <= limit {
            let w0 = try image.readUInt32(at: scan)
            let w1 = try image.readUInt32(at: scan + 4)
            // `mov wZero, #0` (0x5280_0000 | reg) followed by `mov wErr, #0x16` (0x5280_02C0 | reg)
            if (w0 & 0xFFFF_FFE0) == 0x5280_0000,
               (w1 & 0xFFFF_FFE0) == 0x5280_02C0
            {
                matches.append(scan)
            }
            scan += 4
        }
        guard matches.count == 1 else { return nil }
        return matches[0]
    }

    private func encodeBHi(at offset: UInt64, target: UInt64) -> UInt32? {
        let delta = Int64(bitPattern: target) - Int64(bitPattern: offset)
        guard (delta & 3) == 0 else { return nil }
        let imm19 = delta >> 2
        guard imm19 >= -(1 << 18), imm19 < (1 << 18) else { return nil }
        let encodedImm = UInt32(bitPattern: Int32(imm19)) & 0x7FFFF
        return 0x5400_0008 | (encodedImm << 5)
    }
}
