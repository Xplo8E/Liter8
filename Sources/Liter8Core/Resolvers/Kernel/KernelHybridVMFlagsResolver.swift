import Foundation

/// Allows `VM_FLAGS_GUARD_OBJECT_OPTOUT` (`0x0040_0000`, bit 22) in `22H390`
/// user-facing `mach_vm_allocate` / `vm_allocate` / `mach_vm_map` / `vm_map`
/// flag validation masks so `24B156` userland callers match `24B156` XNU ABI.
///
/// ## Observed `24B156`-on-`22H390` Failure Evidence
/// - On the live 964-record `iPhone11,6` (`d331pap`) boot:
///   - `searchd` logs `Can't open dataclass:NSFileProtectionCompleteUntilFirstUserAuthentication - Not fully created`
///     (`105x/15s`).
///   - `assetsd` loops dropping the Spotlight index (`searchIndexVersion: 18009 != SEARCH_INDEX_VERSION: 27016`),
///     emitting `CSIndexErrorDomain Code=-1000` (`103x/15s` + `74x/15s`).
///   - `maild` fails searchable-item indexing with `CSIndexErrorDomain Code=-1000`.
///   - `coreduetd.cpu_resource-2026-12-19-151340.ips` burns 90s CPU over 132s (68%)
///     `On Behalf Of: searchd [198]` via `SpotlightReceiver -> CoreDuet -> BiomeStorage`.
/// - All four Spotlight index directories contain `errorFile1/2/3`:
///   - `ContentIndex.c:414: create index fail 2`
///   - `JHContentIndex.c:1547: createIndex open indexIds fail, 2`
///   - `ContentIndexCommon.c:299: indexState fd_create fail, 2`
/// - `fs_usage` shows `open_dprotected_np` on `0.indexIds` succeeds, followed 28 us
///   later by `guarded_close_np` with no `mmap` or `ftruncate`.
/// - `24B156` `SpotlightIndex:_open_index_file` calls `MetadataUtilities:_fd_mmap`
///   (`0x1ba7abad4`), which at `0x1ba7abb68..0x1ba7abb7c` calls
///   `mach_vm_allocate(mach_task_self_, &addr, 0x8000, 0x00400001)`
///   (`VM_FLAGS_ANYWHERE | VM_FLAGS_GUARD_OBJECT_OPTOUT`). Because `mach_vm_allocate`
///   returns `kern_return_t` (`KERN_INVALID_ARGUMENT = 4`) without modifying `errno`,
///   `errorFile2` logs a stale `errno = 2` left over from earlier `unlink` calls.
///
/// ## Observed `22H390` vs `24B156` Kernel Comparison
/// - In `iPhoneOS27.0.sdk/usr/include/mach/vm_statistics.h`:
///   - `VM_FLAGS_USER_ALLOCATE = 0xFF40_709F` -> rejected mask `~0xFF40_709F = 0x00BF_8F60`.
///   - `VM_FLAGS_USER_MAP      = 0xFFD0_709F` -> rejected mask `~0xFFD0_709F = 0x002F_8F60`.
///   - Bit 22 (`0x0040_0000`) is `VM_FLAGS_GUARD_OBJECT_OPTOUT` (opt out of guard
///     object allocation policy; use first-fit allocation order).
/// - In `24B156` XNU, `0x00BF_8F60` appears at 3 allocate sites and `0x002F_8F60`
///   appears at 6 map sites (bit 22 cleared in all 9; `0x0007_0000` superpage bits
///   rejected up front).
/// - In `22H390` XNU, bit 22 (`0x0040_0000`) is still rejected with
///   `KERN_INVALID_ARGUMENT (4)` at exactly 5 sites inside
///   `com.apple.kernel.__TEXT_EXEC,__text`:
///   - `mach_vm_allocate_kernel`   (`0x00F4_A528`): `0x00F8_8F60` -> `0x00B8_8F60`
///   - `mach_vm_allocate_external` (`0x00FA_20D8`): `0x00F8_8F60` -> `0x00B8_8F60`
///   - `vm_allocate_external`      (`0x00FA_213C`): `0x00F8_8F60` -> `0x00B8_8F60`
///   - `mach_vm_map_external`      (`0x00FA_26C4`): `0x0068_8F60` -> `0x0028_8F60`
///   - `vm_map_external`           (`0x00FA_2728`): `0x0068_8F60` -> `0x0028_8F60`
/// - Safety: `22H390` ignores bit 22 downstream in `mach_vm_allocate_kernel`,
///   `vm_map_enter` (`0x00F5_0C74`; `0x00F5_15D0` extracts bit 52 via
///   `(x21 >> 22) & 0x4000_0000`), and `vm_map_enter_mem_object` (`0x00F5_4984`),
///   and `22H390` already allocates in first-fit order (no guard-object policy).
///   Superpage bits `0x0007_0000` remain rejected inside `vm_map_enter` (`0x00F5_0CBC`).
///   Non-hybrid `boot-sep` (`274` records) does not include this resolver.
///
/// ## Semantic Resolution Strategy (Zero Hardcoded Offsets)
/// 1. Scan all executable code ranges for
///    `MOVZ Wd, #0x8F60; MOVK Wd, #hi16, LSL #16; TST (X|W)n, (X|W)d`
///    and reject any unrecognized `hi16` (including `24B156`'s `0x00BF`/`0x002F`)
///    or malformed check.
/// 2. Require exactly:
///    - 1 kernel allocate site (`TST X3, Xd`, `hi16` in `{0x00F8, 0x00B8}`),
///      preceded by `CBZ X0` and `PACIBSP`, whose `B.EQ` skips `MOV W19, #4; B`.
///    - 2 external allocate wrappers (`TST W3, Wd`, `hi16` in `{0x00F8, 0x00B8}`),
///      whose `B.EQ` target runs `EOR W3, W3, #1; MOV X4, #0` and tail-branches
///      (`B`) directly to that kernel allocate entry.
///    - 2 external map wrappers (`TST W4, Wd`, `hi16` in `{0x0068, 0x0028}`),
///      falling through to `MOV W0, #4; RET`, whose `B.EQ` target starts with
///      `PACIBSP`, runs `EOR W4, W4, #1`, and calls (`BL`) one shared map helper.
/// 3. Enforce all-or-nothing clean vs already-patched state across all 5 edits,
///    emitting 4-byte `MOVK` edits clearing only bit `0x0040` (`VM_FLAGS_GUARD_OBJECT_OPTOUT`).
public struct KernelHybridVMFlagsResolver: Sendable {
    public static let name = "kernel-hybrid-vm-flags"

    private static let rejectedMaskLo16: UInt16 = 0x8F60
    private static let guardObjectOptOutHi16: UInt16 = 0x0040

    private static let allocateCleanHi16: UInt16 = 0x00F8
    private static let allocatePatchedHi16: UInt16 = 0x00B8
    private static let mapCleanHi16: UInt16 = 0x0068
    private static let mapPatchedHi16: UInt16 = 0x0028

    // Encoded ARM64 constants used for structural validation.
    private static let movW19Imm4: UInt32 = 0x5280_0093 // mov w19, #4 (KERN_INVALID_ARGUMENT)
    private static let movW0Imm4: UInt32 = 0x5280_0080  // mov w0, #4  (KERN_INVALID_ARGUMENT)
    private static let eorW3Imm1: UInt32 = 0x5200_0063  // eor w3, w3, #1
    private static let eorW4Imm1: UInt32 = 0x5200_0084  // eor w4, w4, #1
    private static let movX4Zero: UInt32 = 0xD280_0004  // mov x4, #0
    private static let retWord: UInt32 = 0xD65F_03C0    // ret

    private enum MaskState: Equatable {
        case clean
        case patched
    }

    private struct CandidateSite {
        let movzOffset: UInt64
        let movkOffset: UInt64
        let rd: UInt32
        let rn: UInt32
        let is64Bit: Bool
        let hi16: UInt16
        let beqTarget: UInt64
    }

    private struct KernelAllocateSite {
        let candidate: CandidateSite
        let entryOffset: UInt64
        let state: MaskState
    }

    private struct ExternalAllocateSite {
        let candidate: CandidateSite
        let tailTarget: UInt64
        let state: MaskState
    }

    private struct ExternalMapSite {
        let candidate: CandidateSite
        let enterCallTarget: UInt64
        let state: MaskState
    }

    public init() {}

    public func resolve(in image: BinaryImage) throws -> [PatchRecord] {
        let layout = try MachOLayout(image: image)
        guard !layout.executableFileRanges.isEmpty else {
            throw PatchfinderError.missingAnchor("executable text ranges")
        }

        let candidates = try scanRejectedMaskSites(in: image, layout: layout)
        guard !candidates.isEmpty else {
            throw PatchfinderError.missingAnchor("VM_FLAGS rejected-mask (0x????8f60) checks")
        }

        var kernelAllocates: [KernelAllocateSite] = []
        var externalAllocates: [ExternalAllocateSite] = []
        var externalMaps: [ExternalMapSite] = []

        for site in candidates {
            switch site.hi16 {
            case Self.allocateCleanHi16, Self.allocatePatchedHi16:
                let state: MaskState = (site.hi16 == Self.allocateCleanHi16) ? .clean : .patched
                if site.is64Bit {
                    let entry = try validateKernelAllocateSite(site, in: image, layout: layout)
                    kernelAllocates.append(KernelAllocateSite(
                        candidate: site,
                        entryOffset: entry,
                        state: state
                    ))
                } else {
                    let tailTarget = try validateExternalAllocateSite(site, in: image, layout: layout)
                    externalAllocates.append(ExternalAllocateSite(
                        candidate: site,
                        tailTarget: tailTarget,
                        state: state
                    ))
                }
            case Self.mapCleanHi16, Self.mapPatchedHi16:
                let state: MaskState = (site.hi16 == Self.mapCleanHi16) ? .clean : .patched
                let callTarget = try validateExternalMapSite(site, in: image, layout: layout)
                externalMaps.append(ExternalMapSite(
                    candidate: site,
                    enterCallTarget: callTarget,
                    state: state
                ))
            default:
                throw PatchfinderError.noCandidate(
                    "unsupported VM_FLAGS rejected mask \(String(format: "0x%04x8f60", site.hi16)) at \(site.movzOffset.hex)"
                )
            }
        }

        guard kernelAllocates.count == 1 else {
            throw PatchfinderError.ambiguousCandidate(
                "\(Self.name).mach-vm-allocate-kernel",
                offsets: kernelAllocates.map(\.candidate.movkOffset)
            )
        }
        guard externalAllocates.count == 2 else {
            throw PatchfinderError.ambiguousCandidate(
                "\(Self.name).allocate-external",
                offsets: externalAllocates.map(\.candidate.movkOffset)
            )
        }
        guard externalMaps.count == 2 else {
            throw PatchfinderError.ambiguousCandidate(
                "\(Self.name).map-external",
                offsets: externalMaps.map(\.candidate.movkOffset)
            )
        }

        let kernelAllocate = kernelAllocates[0]
        let sortedExtAlloc = externalAllocates.sorted { $0.candidate.movkOffset < $1.candidate.movkOffset }
        let sortedExtMap = externalMaps.sorted { $0.candidate.movkOffset < $1.candidate.movkOffset }

        for ext in sortedExtAlloc {
            guard ext.tailTarget == kernelAllocate.entryOffset else {
                throw PatchfinderError.noCandidate(
                    "external allocate wrapper at \(ext.candidate.movkOffset.hex) branches to \(ext.tailTarget.hex), expected \(kernelAllocate.entryOffset.hex)"
                )
            }
        }

        let mapTargets = Set(sortedExtMap.map(\.enterCallTarget))
        guard mapTargets.count == 1 else {
            throw PatchfinderError.noCandidate(
                "external map wrappers disagree on vm_map_enter callee: \(mapTargets.sorted().map(\.hex))"
            )
        }

        let allStates = Set(
            [kernelAllocate.state]
                + sortedExtAlloc.map(\.state)
                + sortedExtMap.map(\.state)
        )
        guard allStates.count == 1 else {
            throw PatchfinderError.noCandidate("mixed VM_FLAGS mask state across resolved sites")
        }

        var records: [PatchRecord] = []
        records.reserveCapacity(5)

        records.append(makeRecord(
            id: "kernel.hybrid-vm-flags.mach-vm-allocate-kernel",
            site: kernelAllocate.candidate,
            cleanHi16: Self.allocateCleanHi16,
            patchedHi16: Self.allocatePatchedHi16,
            summary: "Allow VM_FLAGS_GUARD_OBJECT_OPTOUT (0x00400000) in mach_vm_allocate_kernel flag mask",
            evidence: [
                "24B156 MetadataUtilities:_fd_mmap passes VM_FLAGS_ANYWHERE | VM_FLAGS_GUARD_OBJECT_OPTOUT (0x00400001) to mach_vm_allocate",
                "mach_vm_allocate_kernel entry \(kernelAllocate.entryOffset.hex) rejects 0x00f88f60 with KERN_INVALID_ARGUMENT (4); clearing bit 22 produces 0x00b88f60",
                "22H390 ignores bit 22 downstream and keeps 0x00070000 superpage rejection in vm_map_enter",
            ]
        ))

        for (index, ext) in sortedExtAlloc.enumerated() {
            records.append(makeRecord(
                id: "kernel.hybrid-vm-flags.allocate-external-\(index)",
                site: ext.candidate,
                cleanHi16: Self.allocateCleanHi16,
                patchedHi16: Self.allocatePatchedHi16,
                summary: "Allow VM_FLAGS_GUARD_OBJECT_OPTOUT (0x00400000) in external vm_allocate wrapper \(index)",
                evidence: [
                    "Wrapper at \(ext.candidate.movzOffset.hex) runs EOR W3, W3, #1; MOV X4, #0 and tail-branches to mach_vm_allocate_kernel \(kernelAllocate.entryOffset.hex)",
                    "Clears bit 22 (0x00f88f60 -> 0x00b88f60) to match 24B156 VM_FLAGS_USER_ALLOCATE",
                ]
            ))
        }

        for (index, map) in sortedExtMap.enumerated() {
            records.append(makeRecord(
                id: "kernel.hybrid-vm-flags.map-external-\(index)",
                site: map.candidate,
                cleanHi16: Self.mapCleanHi16,
                patchedHi16: Self.mapPatchedHi16,
                summary: "Allow VM_FLAGS_GUARD_OBJECT_OPTOUT (0x00400000) in external vm_map wrapper \(index)",
                evidence: [
                    "Wrapper at \(map.candidate.movzOffset.hex) runs EOR W4, W4, #1 and calls shared map helper \(map.enterCallTarget.hex)",
                    "Clears bit 22 (0x00688f60 -> 0x00288f60) to match 24B156 VM_FLAGS_USER_MAP inheritance of VM_FLAGS_USER_ALLOCATE",
                ]
            ))
        }

        var seenOffsets = Set<UInt64>()
        for record in records {
            guard seenOffsets.insert(record.offset).inserted else {
                throw PatchfinderError.overlappingPatches(offset: record.offset)
            }
        }
        return records
    }

    // MARK: - Discovery

    private func scanRejectedMaskSites(
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> [CandidateSite] {
        var sites: [CandidateSite] = []
        for range in layout.executableFileRanges {
            let alignedStart = (range.lowerBound + 3) & ~3
            guard range.upperBound >= alignedStart + 16 else { continue }
            var offset = alignedStart
            while offset + 16 <= range.upperBound {
                guard let w0 = try? image.readUInt32(at: offset) else { break }
                if let (rd0, imm0) = Self.decodeMovzW(w0), imm0 == Self.rejectedMaskLo16 {
                    let w1 = try image.readUInt32(at: offset + 4)
                    if let (rd1, hi16) = Self.decodeMovkWShift16(w1), rd1 == rd0 {
                        let w2 = try image.readUInt32(at: offset + 8)
                        let w3 = try image.readUInt32(at: offset + 12)
                        guard let tst = Self.decodeTstRegister(w2), tst.rm == rd0 else {
                            throw PatchfinderError.noCandidate(
                                "malformed TST after 0x8f60 mask load at \(offset.hex): \(w2.hex)"
                            )
                        }
                        guard Self.isCondBranchEQ(w3),
                              let beqTarget = ARM64.conditionalTarget(instruction: w3, at: offset + 12),
                              layout.executableFileRanges.contains(where: { $0.contains(beqTarget) }) else {
                            throw PatchfinderError.noCandidate(
                                "missing B.EQ after VM_FLAGS TST at \((offset + 12).hex): \(w3.hex)"
                            )
                        }
                        sites.append(CandidateSite(
                            movzOffset: offset,
                            movkOffset: offset + 4,
                            rd: rd0,
                            rn: tst.rn,
                            is64Bit: tst.is64Bit,
                            hi16: hi16,
                            beqTarget: beqTarget
                        ))
                    }
                }
                offset += 4
            }
        }
        return sites
    }

    // MARK: - Structural validators

    private func validateKernelAllocateSite(
        _ site: CandidateSite,
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> UInt64 {
        guard site.rn == 3 else {
            throw PatchfinderError.noCandidate(
                "mach_vm_allocate_kernel candidate at \(site.movzOffset.hex) tests x\(site.rn), expected x3"
            )
        }
        guard site.movzOffset >= 4,
              let cbzWord = try? image.readUInt32(at: site.movzOffset - 4),
              Self.isCBZX0(cbzWord) else {
            throw PatchfinderError.noCandidate(
                "mach_vm_allocate_kernel candidate at \(site.movzOffset.hex) missing preceding CBZ X0"
            )
        }
        guard try image.readUInt32(at: site.movzOffset + 16) == Self.movW19Imm4 else {
            throw PatchfinderError.noCandidate(
                "mach_vm_allocate_kernel candidate at \(site.movzOffset.hex) does not return KERN_INVALID_ARGUMENT (w19=4)"
            )
        }
        let branchOut = try image.readUInt32(at: site.movzOffset + 20)
        guard (branchOut & 0xFC00_0000) == 0x1400_0000,
              ARM64.directBranchTarget(instruction: branchOut, at: site.movzOffset + 20) != nil else {
            throw PatchfinderError.noCandidate(
                "mach_vm_allocate_kernel candidate at \(site.movzOffset.hex) missing epilogue branch"
            )
        }
        guard site.beqTarget >= site.movzOffset + 24, site.beqTarget <= site.movzOffset + 0x40 else {
            throw PatchfinderError.noCandidate(
                "mach_vm_allocate_kernel candidate at \(site.movzOffset.hex) has unexpected B.EQ target \(site.beqTarget.hex)"
            )
        }

        var cursor = site.movzOffset
        var entryOffset: UInt64?
        for _ in 0..<12 {
            guard cursor >= 4 else { break }
            cursor -= 4
            guard layout.executableFileRanges.contains(where: { $0.contains(cursor) }),
                  let word = try? image.readUInt32(at: cursor) else { break }
            if word == ARM64.pacibsp {
                entryOffset = cursor
                break
            }
        }
        guard let entry = entryOffset else {
            throw PatchfinderError.noCandidate(
                "mach_vm_allocate_kernel candidate at \(site.movzOffset.hex) missing PACIBSP prologue"
            )
        }
        return entry
    }

    private func validateExternalAllocateSite(
        _ site: CandidateSite,
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> UInt64 {
        guard site.rn == 3 else {
            throw PatchfinderError.noCandidate(
                "allocate external wrapper at \(site.movzOffset.hex) tests w\(site.rn), expected w3"
            )
        }
        let w0 = try image.readUInt32(at: site.beqTarget)
        let w1 = try image.readUInt32(at: site.beqTarget + 4)
        guard w0 == Self.eorW3Imm1, w1 == Self.movX4Zero else {
            throw PatchfinderError.noCandidate(
                "allocate external wrapper B.EQ target \(site.beqTarget.hex) missing EOR W3,#1; MOV X4,#0"
            )
        }
        for step in 2..<8 {
            let addr = site.beqTarget + UInt64(step * 4)
            guard layout.executableFileRanges.contains(where: { $0.contains(addr) }) else { break }
            let word = try image.readUInt32(at: addr)
            if (word & 0xFC00_0000) == 0x1400_0000,
               let target = ARM64.directBranchTarget(instruction: word, at: addr) {
                return target
            }
        }
        throw PatchfinderError.noCandidate(
            "allocate external wrapper at \(site.movzOffset.hex) missing tail branch to mach_vm_allocate_kernel"
        )
    }

    private func validateExternalMapSite(
        _ site: CandidateSite,
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> UInt64 {
        guard !site.is64Bit, site.rn == 4 else {
            throw PatchfinderError.noCandidate(
                "map external wrapper at \(site.movzOffset.hex) tests \(site.is64Bit ? "x" : "w")\(site.rn), expected w4"
            )
        }
        let errWord = try image.readUInt32(at: site.movzOffset + 16)
        let retWord = try image.readUInt32(at: site.movzOffset + 20)
        guard errWord == Self.movW0Imm4, retWord == Self.retWord else {
            throw PatchfinderError.noCandidate(
                "map external wrapper at \(site.movzOffset.hex) missing MOV W0, #4; RET"
            )
        }
        guard site.beqTarget == site.movzOffset + 24,
              try image.readUInt32(at: site.beqTarget) == ARM64.pacibsp else {
            throw PatchfinderError.noCandidate(
                "map external wrapper at \(site.movzOffset.hex) missing PACIBSP at B.EQ target \(site.beqTarget.hex)"
            )
        }

        var sawEorW4 = false
        for step in 1..<20 {
            let addr = site.beqTarget + UInt64(step * 4)
            guard layout.executableFileRanges.contains(where: { $0.contains(addr) }) else { break }
            let word = try image.readUInt32(at: addr)
            if word == Self.eorW4Imm1 {
                sawEorW4 = true
            }
            if sawEorW4,
               (word & 0xFC00_0000) == 0x9400_0000,
               let target = ARM64.directBranchTarget(instruction: word, at: addr) {
                return target
            }
        }
        throw PatchfinderError.noCandidate(
            "map external wrapper at \(site.movzOffset.hex) missing EOR W4,#1 + BL vm_map_enter"
        )
    }

    // MARK: - Record builder & instruction decoders

    private func makeRecord(
        id: String,
        site: CandidateSite,
        cleanHi16: UInt16,
        patchedHi16: UInt16,
        summary: String,
        evidence: [String]
    ) -> PatchRecord {
        precondition((cleanHi16 & ~Self.guardObjectOptOutHi16) == patchedHi16)
        let original = Self.encodeMovkWShift16(rd: site.rd, imm16: cleanHi16)
        let replacement = Self.encodeMovkWShift16(rd: site.rd, imm16: patchedHi16)
        return PatchRecord(
            id: id,
            component: "kernelcache",
            offset: site.movkOffset,
            original: original,
            replacement: replacement,
            summary: summary,
            evidence: evidence
        )
    }

    /// Decodes `MOVZ Wd, #imm16, LSL #0` (`0x5280_0000`).
    private static func decodeMovzW(_ word: UInt32) -> (rd: UInt32, imm16: UInt16)? {
        guard (word & 0xFFE0_0000) == 0x5280_0000 else { return nil }
        return (word & 0x1F, UInt16((word >> 5) & 0xFFFF))
    }

    /// Decodes `MOVK Wd, #imm16, LSL #16` (`0x72A0_0000`).
    private static func decodeMovkWShift16(_ word: UInt32) -> (rd: UInt32, imm16: UInt16)? {
        guard (word & 0xFFE0_0000) == 0x72A0_0000 else { return nil }
        return (word & 0x1F, UInt16((word >> 5) & 0xFFFF))
    }

    /// Encodes `MOVK Wd, #imm16, LSL #16`.
    private static func encodeMovkWShift16(rd: UInt32, imm16: UInt16) -> UInt32 {
        0x72A0_0000 | (UInt32(imm16) << 5) | (rd & 0x1F)
    }

    /// Decodes `TST (X|W)n, (X|W)m` (alias of `ANDS (X|W)ZR, (X|W)n, (X|W)m`, LSL #0).
    private static func decodeTstRegister(_ word: UInt32) -> (is64Bit: Bool, rn: UInt32, rm: UInt32)? {
        guard (word & 0x7FE0_FC1F) == 0x6A00_001F else { return nil }
        return ((word >> 31) == 1, (word >> 5) & 0x1F, (word >> 16) & 0x1F)
    }

    /// Returns true for `B.EQ` (`0x5400_0000` with `cond == 0`).
    private static func isCondBranchEQ(_ word: UInt32) -> Bool {
        (word & 0xFF00_001F) == 0x5400_0000
    }

    /// Returns true for `CBZ X0, ...`.
    private static func isCBZX0(_ word: UInt32) -> Bool {
        (word & 0xFF00_001F) == 0xB400_0000
    }
}
