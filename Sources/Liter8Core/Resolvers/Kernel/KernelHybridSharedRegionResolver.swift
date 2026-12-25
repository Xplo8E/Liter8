import Foundation

/// Expands XNU's 64-bit `SHARED_REGION_SIZE_ARM64` bound on `22H390` from
/// `0x180000000` (6 GiB) to `0x200000000` (8 GiB) so iOS 27 `dyld_shared_cache`
/// images larger than 6 GiB fit within the shared region.
///
/// Binary inspection of `24B156` (`27.2.1` on A13) shows Apple's own default
/// 64-bit ARM64 shared-region geometry uses:
/// - `SHARED_REGION_BASE_ARM64 = 0x180000000` (6 GiB, unchanged)
/// - `SHARED_REGION_SIZE_ARM64 = 0x200000000` (8 GiB, upper VA `0x380000000`)
/// - `VM_MAX_ADDRESS = 0x0fc0000000` (63 GiB on 64-bit A13 iOS)
///
/// On `22H390` (`xnu-11417.140.69.706.66~1/RELEASE_ARM64_T8020`),
/// `SHARED_REGION_SIZE_ARM64` (`0x180000000`) is encoded as a single
/// `ORR Xd, XZR, #0x180000000` (`0xB261_07E0 | Rd`) in two places:
/// 1. `vm_shared_region_create`: sets `xSize` passed to `vm_map_create_options`,
///    stored into `mem_entry->size`, `sr_size`, and `sr_pmap_nesting_size`,
///    paired directly beside `mov xBase, #0x180000000` (`SHARED_REGION_BASE_ARM64`,
///    preserved untouched).
/// 2. The exception-handler shared-region range check (`"exc handler"` helper):
///    subtracts `SHARED_REGION_BASE_ARM64` (`0x180000000`) from the fault VA and
///    compares against `SHARED_REGION_SIZE_ARM64` (`0x180000000`) before tagging
///    exception metadata with bit `0x400`.
public struct KernelHybridSharedRegionResolver: Sendable {
    public static let name = "kernel-hybrid-shared-region"

    /// Fixed 64-bit shared-region base VA on ARM64 (`SHARED_REGION_BASE_ARM64`).
    public static let sharedRegionBaseARM64: UInt64 = 0x1_8000_0000
    /// Stock `22H390` 64-bit shared-region size (`SHARED_REGION_SIZE_ARM64` = 6 GiB).
    public static let stockSharedRegionSizeARM64: UInt64 = 0x1_8000_0000
    /// Expanded 64-bit shared-region size (`8 GiB`), matching `24B156` A13 defaults.
    public static let expandedSharedRegionSizeARM64: UInt64 = 0x2_0000_0000
    /// Minimum ARM64 `pmap_nest` / shared-region alignment (`32 MiB`).
    public static let requiredAlignment: UInt64 = 0x0200_0000
    /// Observed 64-bit user task ceiling (`VM_MAX_ADDRESS = 0x0fc0000000`, 63 GiB).
    public static let arm64UserVACeiling: UInt64 = 0x0f_c000_0000

    private static let lastIDWrappedAnchor = "shared_region: vm_shared_region_lastid wrapped @%s:%d"
    private static let excHandlerAnchor = "exc handler"

    public init() {}

    public func resolve(in image: BinaryImage) throws -> [PatchRecord] {
        try validateTargetGeometry()
        let layout = try MachOLayout(image: image)

        let createRecord = try resolveSharedRegionCreateSize(in: image, layout: layout)
        let excBoundsRecord = try resolveExceptionBoundsSize(in: image, layout: layout)
        return [createRecord, excBoundsRecord]
    }

    private func validateTargetGeometry() throws {
        guard Self.expandedSharedRegionSizeARM64 > Self.stockSharedRegionSizeARM64 else {
            throw PatchfinderError.invalidPatch(
                id: "kernel.hybrid-shared-region.geometry",
                reason: "expanded shared region size does not exceed stock size"
            )
        }
        guard Self.expandedSharedRegionSizeARM64 % Self.requiredAlignment == 0 else {
            throw PatchfinderError.invalidPatch(
                id: "kernel.hybrid-shared-region.geometry",
                reason: "expanded shared region size violates 32 MiB ARM64 alignment"
            )
        }
        let (endAddress, overflow) = Self.sharedRegionBaseARM64.addingReportingOverflow(
            Self.expandedSharedRegionSizeARM64
        )
        guard !overflow, endAddress <= Self.arm64UserVACeiling else {
            throw PatchfinderError.invalidPatch(
                id: "kernel.hybrid-shared-region.geometry",
                reason: "expanded shared region exceeds 64-bit user VA ceiling"
            )
        }
    }

    private func resolveSharedRegionCreateSize(
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> PatchRecord {
        let stringMatches = image.findAll(utf8: Self.lastIDWrappedAnchor, nulTerminated: true)
        guard !stringMatches.isEmpty else {
            throw PatchfinderError.missingAnchor(Self.lastIDWrappedAnchor)
        }
        guard stringMatches.count == 1 else {
            throw PatchfinderError.ambiguousAnchor(Self.lastIDWrappedAnchor, count: stringMatches.count)
        }

        let xrefs = try layout.adrpAddReferences(toFileOffset: stringMatches[0])
        guard !xrefs.isEmpty else {
            throw PatchfinderError.missingAnchor("\(Self.lastIDWrappedAnchor) xref")
        }
        guard xrefs.count == 1 else {
            throw PatchfinderError.ambiguousAnchor("\(Self.lastIDWrappedAnchor) xref", count: xrefs.count)
        }

        let xrefOffset = xrefs[0].adrpOffset
        let scanStart = xrefOffset > 0x900 ? xrefOffset - 0x900 : 0
        let functionStart = latestFunctionPrologue(in: image, from: scanStart, upTo: xrefOffset) ?? scanStart
        let cpuTypeLoads = cpuTypeARM64Loads(in: image, range: functionStart..<xrefOffset)
        guard !cpuTypeLoads.isEmpty else {
            throw PatchfinderError.missingAnchor("CPU_TYPE_ARM64 constant inside vm_shared_region_create")
        }

        // Match the unique 64-bit ARM64 setup inside vm_shared_region_create:
        //   cmp  wCpu, wArm64              (0x6B00001F | (wArm64 << 16) | (wCpu << 5))
        //   b.ne panic                     (0x54000001, cond = NE)
        //   mov  xSize, #0x180000000       (0xB26107E0 | Rd_size) [or patched 0xD2C00040 | Rd_size]
        //   mov  xBase, #0x180000000       (0xB26107E0 | Rd_base, untouched SHARED_REGION_BASE_ARM64)
        //   b    common_init               (0x14000000, unconditional branch)
        var candidates: [(offset: UInt64, register: UInt32)] = []
        var cursor = functionStart
        while cursor + 20 <= xrefOffset {
            let cmpInsn = try image.readUInt32(at: cursor)
            let bneInsn = try image.readUInt32(at: cursor + 4)
            let sizeInsn = try image.readUInt32(at: cursor + 8)
            let baseInsn = try image.readUInt32(at: cursor + 12)
            let branchInsn = try image.readUInt32(at: cursor + 16)

            let cmpFixedMask: UInt32 = 0xFFE0_001F
            let comparedReg = (cmpInsn >> 16) & 0x1F
            let cmpMatches = (cmpInsn & cmpFixedMask) == 0x6B00_001F
                && cpuTypeLoads.contains(where: { $0.offset < cursor && $0.register == comparedReg })
            let bneMatches = (bneInsn & 0xFF00_001F) == 0x5400_0001
            let isBaseConst = (baseInsn & 0xFFFF_FFE0) == 0xB261_07E0
            let isSizeClean = (sizeInsn & 0xFFFF_FFE0) == 0xB261_07E0
            let isSizePatched = (sizeInsn & 0xFFFF_FFE0) == 0xD2C0_0040
            let isBranch = (branchInsn & 0xFC00_0000) == 0x1400_0000

            if cmpMatches, bneMatches, isBaseConst, isSizeClean || isSizePatched, isBranch {
                let sizeReg = sizeInsn & 0x1F
                let baseReg = baseInsn & 0x1F
                if sizeReg != baseReg,
                   let branchTarget = ARM64.directBranchTarget(instruction: branchInsn, at: cursor + 16),
                   branchTarget > cursor + 16,
                   branchTarget < xrefOffset,
                   try confirmsSharedRegionPairStores(
                       in: image,
                       from: branchTarget,
                       limit: min(xrefOffset, branchTarget + 0x180),
                       baseRegister: baseReg,
                       sizeRegister: sizeReg
                   ) {
                    candidates.append((offset: cursor + 8, register: sizeReg))
                }
            }
            cursor += 4
        }

        guard !candidates.isEmpty else {
            throw PatchfinderError.noCandidate("kernel.hybrid-shared-region.create-size")
        }
        guard candidates.count == 1 else {
            throw PatchfinderError.ambiguousCandidate(
                "kernel.hybrid-shared-region.create-size",
                offsets: candidates.map(\.offset)
            )
        }

        let match = candidates[0]
        let originalWord: UInt32 = 0xB261_07E0 | match.register // ORR Xd, XZR, #0x180000000
        let replacementWord: UInt32 = 0xD2C0_0040 | match.register // MOVZ Xd, #2, LSL #32 (#0x200000000)

        return PatchRecord(
            id: "kernel.hybrid-shared-region.create-size",
            component: "kernel",
            offset: match.offset,
            original: originalWord,
            replacement: replacementWord,
            summary: "Expand SHARED_REGION_SIZE_ARM64 in vm_shared_region_create from 0x180000000 (6 GiB) to 0x200000000 (8 GiB).",
            evidence: [
                "vm_shared_region_lastid xref=0x\(String(xrefOffset, radix: 16))",
                "baseReg=x\(baseRegNote(sizeInsnOffset: match.offset, in: image)) preserved (#0x180000000)",
                "confirmed by vm_map_create max arg and sr_size/sr_pmap_nesting_size STP stores",
            ]
        )
    }

    private func resolveExceptionBoundsSize(
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> PatchRecord {
        let excMatches = image.findAll(utf8: Self.excHandlerAnchor, nulTerminated: true)
        guard !excMatches.isEmpty else {
            throw PatchfinderError.missingAnchor(Self.excHandlerAnchor)
        }
        guard excMatches.count == 1 else {
            throw PatchfinderError.ambiguousAnchor(Self.excHandlerAnchor, count: excMatches.count)
        }

        let xrefs = try layout.adrpAddReferences(toFileOffset: excMatches[0])
        guard !xrefs.isEmpty else {
            throw PatchfinderError.missingAnchor("\(Self.excHandlerAnchor) xref")
        }
        guard xrefs.count == 1 else {
            throw PatchfinderError.ambiguousAnchor("\(Self.excHandlerAnchor) xref", count: xrefs.count)
        }

        let addOffset = xrefs[0].addOffset
        let blSearchEnd = min(UInt64(image.count), addOffset + 0x40)

        // Collect all BL targets shortly after the "exc handler" string reference and scan each
        // helper for the exact fault-VA shared-region bounds check:
        //   and  xAddr, xFault, #0xffffffffffffff   (0x9240DC00 | (Rn<<5) | Rd)
        //   mov  xLim, #-0x200000000                 (0xB25F7BE0 | Rk)
        //   movk xLim, #0x8000, lsl #16              (0xF2B00000 | Rk)  -> -0x180000000
        //   add  xAddr, xAddr, xLim                  (0x8B000000 | (Rk<<16) | (xAddr<<5) | xAddr)
        //   mov  xLim, #0x180000000                  (0xB26107E0 | Rk)  [or patched 0xD2C00040 | Rk]
        //   cmp  xAddr, xLim                         (0xEB00001F | (Rk<<16) | (xAddr<<5))
        //   b.hi skip                                (0x54000008, cond = HI)
        //   ... orr xFlag, xFlag, #0x400             (0xB2760000 | (Rt<<5) | Rt)
        var helperTargets: [UInt64] = []
        var scan = addOffset + 4
        while scan + 4 <= blSearchEnd {
            let word = try image.readUInt32(at: scan)
            if let blTargetVA = ARM64.branchLinkTarget(
                instruction: word,
                at: layout.virtualAddress(forFileOffset: scan) ?? scan
            ), let blTarget = layout.fileOffset(forVirtualAddress: blTargetVA) {
                helperTargets.append(blTarget)
            }
            scan += 4
        }
        guard !helperTargets.isEmpty else {
            throw PatchfinderError.missingAnchor("\(Self.excHandlerAnchor) helper call")
        }

        var candidates: [(offset: UInt64, register: UInt32, helper: UInt64)] = []
        var visitedHelpers = Set<UInt64>()
        for helper in helperTargets where visitedHelpers.insert(helper).inserted {
            let helperEnd = min(
                UInt64(image.count),
                ARM64.nextFunctionStart(after: helper, in: image, layout: layout, limit: 0x300)
            )
            var cursor = helper
            while cursor + 28 <= helperEnd {
                let w0 = try image.readUInt32(at: cursor)       // and xAddr, xSrc, #0xffffffffffffff
                let w1 = try image.readUInt32(at: cursor + 4)   // mov xLim, #-0x200000000
                let w2 = try image.readUInt32(at: cursor + 8)   // movk xLim, #0x8000, lsl #16
                let w3 = try image.readUInt32(at: cursor + 12)  // add xAddr, xAddr, xLim
                let w4 = try image.readUInt32(at: cursor + 16)  // mov xLim, #0x180000000 | #0x200000000
                let w5 = try image.readUInt32(at: cursor + 20)  // cmp xAddr, xLim
                let w6 = try image.readUInt32(at: cursor + 24)  // b.hi

                let isTBIMask = (w0 & 0xFFFF_FC00) == 0x9240_DC00
                let addrReg = w0 & 0x1F
                let isNegBaseHigh = (w1 & 0xFFFF_FFE0) == 0xB25F_7BE0
                let limReg = w1 & 0x1F
                let isNegBaseLow = w2 == (0xF2B0_0000 | limReg)
                let expectedAdd = UInt32(0x8B00_0000) | (limReg << 16) | (addrReg << 5) | addrReg
                let isSizeClean = w4 == (0xB261_07E0 | limReg)
                let isSizePatched = w4 == (0xD2C0_0040 | limReg)
                let expectedCmp = UInt32(0xEB00_001F) | (limReg << 16) | (addrReg << 5)
                let isBHI = (w6 & 0xFF00_001F) == 0x5400_0008

                if isTBIMask, isNegBaseHigh, isNegBaseLow, w3 == expectedAdd,
                   isSizeClean || isSizePatched, w5 == expectedCmp, isBHI,
                   try confirmsExceptionFlagStore(in: image, after: cursor + 28, limit: helperEnd) {
                    candidates.append((offset: cursor + 16, register: limReg, helper: helper))
                }
                cursor += 4
            }
        }

        guard !candidates.isEmpty else {
            throw PatchfinderError.noCandidate("kernel.hybrid-shared-region.exception-bounds")
        }
        guard candidates.count == 1 else {
            throw PatchfinderError.ambiguousCandidate(
                "kernel.hybrid-shared-region.exception-bounds",
                offsets: candidates.map(\.offset)
            )
        }

        let match = candidates[0]
        let originalWord: UInt32 = 0xB261_07E0 | match.register // ORR Xd, XZR, #0x180000000
        let replacementWord: UInt32 = 0xD2C0_0040 | match.register // MOVZ Xd, #2, LSL #32 (#0x200000000)

        return PatchRecord(
            id: "kernel.hybrid-shared-region.exception-bounds",
            component: "kernel",
            offset: match.offset,
            original: originalWord,
            replacement: replacementWord,
            summary: "Expand SHARED_REGION_SIZE_ARM64 fault-VA telemetry bound in exception handler helper from 0x180000000 to 0x200000000.",
            evidence: [
                "exc handler xref=0x\(String(xrefs[0].adrpOffset, radix: 16))",
                "helper=0x\(String(match.helper, radix: 16))",
                "paired with -0x180000000 base subtraction and #0x400 exception flag store",
            ]
        )
    }

    private func latestFunctionPrologue(
        in image: BinaryImage,
        from start: UInt64,
        upTo limit: UInt64
    ) -> UInt64? {
        var latest: UInt64?
        var cursor = start
        while cursor + 4 <= limit {
            if let word = try? image.readUInt32(at: cursor), word == ARM64.pacibsp {
                latest = cursor
            }
            cursor += 4
        }
        return latest
    }

    private func cpuTypeARM64Loads(
        in image: BinaryImage,
        range: Range<UInt64>
    ) -> [(offset: UInt64, register: UInt32)] {
        // CPU_TYPE_ARM64 = 0x0100000C:
        //   movz wD, #0xc              (0x52800180 | Rd)
        //   movk wD, #0x100, lsl #16   (0x72A02000 | Rd)
        var loads: [(offset: UInt64, register: UInt32)] = []
        var cursor = range.lowerBound
        while cursor + 8 <= range.upperBound {
            if let w0 = try? image.readUInt32(at: cursor),
               let w1 = try? image.readUInt32(at: cursor + 4),
               (w0 & 0xFFFF_FFE0) == 0x5280_0180,
               (w1 & 0xFFFF_FFE0) == 0x72A0_2000,
               (w0 & 0x1F) == (w1 & 0x1F) {
                loads.append((offset: cursor, register: w0 & 0x1F))
            }
            cursor += 4
        }
        return loads
    }

    private func confirmsSharedRegionPairStores(
        in image: BinaryImage,
        from start: UInt64,
        limit: UInt64,
        baseRegister: UInt32,
        sizeRegister: UInt32
    ) throws -> Bool {
        // Verify:
        // 1. `mov x2, xSize` (ORR x2, xzr, xSize = 0xAA0003E2 | (sizeReg << 16))
        // 2. At least two `stp xBase, xSize, [xRegion, #imm]` (`0xA900_0000` with Rt = baseReg, Rt2 = sizeReg)
        var sawMapSizeArg = false
        var stpCount = 0
        var cursor = start
        while cursor + 4 <= limit {
            let word = try image.readUInt32(at: cursor)
            if word == (0xAA00_03E2 | (sizeRegister << 16)) {
                sawMapSizeArg = true
            }
            // Signed offset 64-bit STP: opc=10(31..30), 101(29..27), V=0(26), 010(25..23), L=0(22) -> 0xA9000000 mask 0xFFC00000
            if (word & 0xFFC0_0000) == 0xA900_0000,
               (word & 0x1F) == baseRegister,
               ((word >> 10) & 0x1F) == sizeRegister {
                stpCount += 1
            }
            cursor += 4
        }
        return sawMapSizeArg && stpCount >= 2
    }

    private func confirmsExceptionFlagStore(
        in image: BinaryImage,
        after start: UInt64,
        limit: UInt64
    ) throws -> Bool {
        let searchEnd = min(limit, start + 16)
        var cursor = start
        while cursor + 4 <= searchEnd {
            let word = try image.readUInt32(at: cursor)
            // ORR Xd, Xd, #0x400: sf=1, opc=01, 100100, N=1, immr=54(0x36), imms=0 -> 0xB276_0000
            if (word & 0xFFFF_FC00) == 0xB276_0000, (word & 0x1F) == ((word >> 5) & 0x1F) {
                return true
            }
            cursor += 4
        }
        return false
    }

    private func baseRegNote(sizeInsnOffset: UInt64, in image: BinaryImage) -> UInt32 {
        ((try? image.readUInt32(at: sizeInsnOffset + 4)) ?? 0) & 0x1F
    }
}
