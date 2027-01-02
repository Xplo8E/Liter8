import Foundation

/// Semantically verifies `mach_msg2_trap` user-option sanitization and validation
/// on `22H390` (`xnu-11417.140.69.706.66~1`) against iOS 27 (`24B156`, `xnu-13432`)
/// Mach IPC ABI requirements.
///
/// ## Observed `22H390` vs `24B156` Binary Evidence
/// Although `<mach/message.h>` shifted private `MACH64_POLICY_*` definitions from
/// `0x0002..0x0200 << 48` (`xnu-11417`) to `0x0020..0x1000 << 32` (`xnu-12377+`),
/// direct inspection of both `22H390` (`mach_msg2_trap` `fo=0xe7f590`, validator
/// `fo=0xe6dab0`) and `24B156` (`fo=0x31e6c34`) plus `24B156` `libsystem_kernel.dylib`
/// (`_mach_msg_overwrite` / `_mach_msg2_internal`) proves that:
/// 1. Both kernels mask the caller-supplied 64-bit `option64` with the **identical**
///    user mask `MACH64_USER_OPTION_MASK = 0x0000_001f_0fb7_dbbf` (`[36:0]` subset),
///    unconditionally stripping `[63:37]` before validation or execution.
/// 2. All shifted `MACH64_POLICY_*` bits occupy `[62:37]`, which are kernel-private
///    flags synthesized exclusively inside `mach_msg2_trap` from thread/`ipc_space`
///    policy state and user bit `16` (`0x10000` = `MACH64_SEND_FILTER_NONFATAL`,
///    mapped internally to bit `50` on `22H390` and bit `38` on `24B156`).
/// 3. Both kernels enforce identical `MACH64_SEND_MSG` validation predicates
///    (`(opt & 0x0d_0000_0000) != 0x01_0000_0000` and
///    `popcount(opt & 0x16_0000_0000) == 1`) returning `0x1000_0013`
///    (`MACH_SEND_INVALID_OPTIONS`) on mismatch.
///
/// Because `22H390` already strips `[63:37]` cleanly and userland binaries only emit
/// bits within `0x0000_001f_0fb7_dbbf`, no binary patch is required or safe to emit
/// (mutating the option validator or trusting caller bits `[44:37]` would bypass
/// Mach IPC policy sanitization). Instead, `resolve(in:)` semantically locates and
/// verifies both `mach_msg2_trap`'s `0x0000_001f_0fb7_dbbf` sanitizer and its option
/// validator, failing closed if an incompatible kernel variant is supplied and
/// returning `[]` when ABI compatibility is confirmed.
public struct KernelHybridMachMsgResolver: Sendable {
    public static let name = "kernel-hybrid-mach-msg"

    public init() {}

    public func resolve(in image: BinaryImage) throws -> [PatchRecord] {
        let layout = try MachOLayout(image: image)
        let executableRanges = layout.executableFileRanges
        guard !executableRanges.isEmpty else {
            throw PatchfinderError.missingAnchor("executable text ranges")
        }

        // Locate the unique MACH64_USER_OPTION_MASK (`0x0000_001f_0fb7_dbbf`)
        // construction and kernel-policy rewrite inside `mach_msg2_trap`:
        //   mov  xD, #0xdbbf                 (0xD29B77E0 | Rd)
        //   movk xD, #0xfb6, lsl #16         (0xF2A1F6C0 | Rd)
        //   movk xD, #0x1f, lsl #32          (0xF2C003E0 | Rd)
        //   orr  xM, xD, #0x10000            (0xB2700000 | (Rd << 5) | Rm)
        //   and  xM, xOpt, xM                (0x8A000000 | (Rm << 16) | (Ropt << 5) | Rm)
        //   and  xD, xOpt, xD                (0x8A000000 | (Rd << 16) | (Ropt << 5) | Rd)
        //   orr  xD, xD, #0x4000000000000    (0xB24E0000 | (Rd << 5) | Rd)
        //   tst  xOpt, #0x10000              (0xF270001F | (Ropt << 5))
        //   csel xOut, xM, xD, eq            (0x9A800000 | (Rd << 16) | (Rm << 5) | Rout)
        var sanitizeMatches: [(offset: UInt64, validatorOffset: UInt64)] = []
        for range in executableRanges {
            var cursor = (range.lowerBound + 3) & ~UInt64(3)
            while cursor + 36 <= range.upperBound {
                let w0 = try image.readUInt32(at: cursor)
                if (w0 & 0xFFFF_FFE0) == 0xD29B_77E0 {
                    let regD = w0 & 0x1F
                    let w1 = try image.readUInt32(at: cursor + 4)
                    let w2 = try image.readUInt32(at: cursor + 8)
                    let w3 = try image.readUInt32(at: cursor + 12)
                    if w1 == (0xF2A1_F6C0 | regD),
                       w2 == (0xF2C0_03E0 | regD),
                       (w3 & 0xFFFF_FC00) == 0xB270_0000,
                       ((w3 >> 5) & 0x1F) == regD {
                        let regM = w3 & 0x1F
                        let w4 = try image.readUInt32(at: cursor + 16)
                        if regM != regD,
                           (w4 & 0xFFE0_FC00) == 0x8A00_0000,
                           (w4 & 0x1F) == regM,
                           ((w4 >> 16) & 0x1F) == regM {
                            let regOpt = (w4 >> 5) & 0x1F
                            let w5 = try image.readUInt32(at: cursor + 20)
                            let w6 = try image.readUInt32(at: cursor + 24)
                            let w7 = try image.readUInt32(at: cursor + 28)
                            let w8 = try image.readUInt32(at: cursor + 32)
                            if w5 == (0x8A00_0000 | (regD << 16) | (regOpt << 5) | regD),
                               w6 == (0xB24E_0000 | (regD << 5) | regD),
                               w7 == (0xF270_001F | (regOpt << 5)),
                               (w8 & 0xFFE0_FC00) == 0x9A80_0000,
                               ((w8 >> 16) & 0x1F) == regD,
                               ((w8 >> 5) & 0x1F) == regM,
                               let validator = try findOptionValidatorCall(
                                   in: image,
                                   layout: layout,
                                   after: cursor + 36,
                                   limit: min(range.upperBound, cursor + 0x90)
                               ),
                               try validatesMachMsg2Options(in: image, at: validator) {
                                sanitizeMatches.append((offset: cursor, validatorOffset: validator))
                            }
                        }
                    }
                }
                cursor += 4
            }
        }

        guard !sanitizeMatches.isEmpty else {
            throw PatchfinderError.missingAnchor("mach_msg2_trap MACH64_USER_OPTION_MASK sanitizer")
        }
        guard sanitizeMatches.count == 1 else {
            throw PatchfinderError.ambiguousAnchor(
                "mach_msg2_trap MACH64_USER_OPTION_MASK sanitizer",
                count: sanitizeMatches.count
            )
        }

        // Verified that caller options outside 0x0000_001f_0fb7_dbbf ([63:37]) are stripped cleanly
        // and option validation matches 24B156 userland without requiring unsafe kernel patches.
        return []
    }

    private func findOptionValidatorCall(
        in image: BinaryImage,
        layout: MachOLayout,
        after start: UInt64,
        limit: UInt64
    ) throws -> UInt64? {
        // Expect within the following instructions:
        //   orr xOut, xIn, #0x8000000000000000   (MACH64_MACH_MSG2: 0xB2410000)
        //   mov x0, xOut                           (0xAA0003E0 | (reg << 16))
        //   bl  <mach_msg2_option_validator>
        var cursor = start
        while cursor + 12 <= limit {
            let w0 = try image.readUInt32(at: cursor)
            if (w0 & 0xFFFF_FC00) == 0xB241_0000 {
                let reg = w0 & 0x1F
                let w1 = try image.readUInt32(at: cursor + 4)
                let w2 = try image.readUInt32(at: cursor + 8)
                if w1 == (0xAA00_03E0 | (reg << 16)),
                   let target = resolveBranchLinkFileOffset(instruction: w2, at: cursor + 8, layout: layout) {
                    return target
                }
            }
            cursor += 4
        }
        return nil
    }

    private func resolveBranchLinkFileOffset(
        instruction: UInt32,
        at offset: UInt64,
        layout: MachOLayout
    ) -> UInt64? {
        guard let va = layout.virtualAddress(forFileOffset: offset),
              let targetVA = ARM64.branchLinkTarget(instruction: instruction, at: va) else {
            return nil
        }
        return layout.fileOffset(forVirtualAddress: targetVA)
    }

    private func validatesMachMsg2Options(
        in image: BinaryImage,
        at validatorStart: UInt64
    ) throws -> Bool {
        let limit = min(UInt64(image.count), validatorStart + 0x90)
        guard validatorStart + 24 <= limit else { return false }

        // Require leading:
        //   mov  xA, #0x8000000000000001   (0xB24107E0 | regA)
        //   bics xzr, xA, x0               (0xEA20001F | (regA << 5))
        let w0 = try image.readUInt32(at: validatorStart)
        let w1 = try image.readUInt32(at: validatorStart + 4)
        guard (w0 & 0xFFFF_FFE0) == 0xB241_07E0 else { return false }
        let regA = w0 & 0x1F
        guard w1 == (0xEA20_001F | (regA << 5)) else { return false }

        var hasMQCheck = false
        var hasOneOfCheck = false
        var hasPopcount = false
        var hasInvalidOptsRet = false
        var cursor = validatorStart + 8
        while cursor + 4 <= limit {
            let word = try image.readUInt32(at: cursor)
            if (word & 0xFFFF_FFE0) == 0xD2C0_01A0 { // mov x*, #0xd00000000
                hasMQCheck = true
            } else if (word & 0xFFFF_FFE0) == 0xD2C0_02C0 { // mov x*, #0x1600000000
                hasOneOfCheck = true
            } else if word == 0x0E20_5800 { // cnt.8b v0, v0
                if cursor + 8 <= limit, (try? image.readUInt32(at: cursor + 4)) == 0x2E30_3800 { // uaddlv.8b h0, v0
                    hasPopcount = true
                }
            } else if word == 0x5280_0260 { // mov w0, #0x13 (MACH_SEND_INVALID_OPTIONS low)
                if cursor + 8 <= limit, (try? image.readUInt32(at: cursor + 4)) == 0x72A2_0000 { // movk w0, #0x1000, lsl #16
                    hasInvalidOptsRet = true
                }
            }
            cursor += 4
        }
        return hasMQCheck && hasOneOfCheck && hasPopcount && hasInvalidOptsRet
    }
}
