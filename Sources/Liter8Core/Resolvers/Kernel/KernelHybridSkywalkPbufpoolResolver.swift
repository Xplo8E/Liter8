import Foundation

/// Aligns `22H390` `kern_pbufpool_create` packet-metadata type/subtype
/// initialization with `24B156` and with `KernelHybridSkywalkMetadataResolver`
/// (`md_type == 2`, `md_subtype == 2`).
///
/// ## Observed Live Failure & Binary Evidence (`iPhone11,6` / `d331pap`)
/// On the 964-record `boot-hybrid-sep` boot (`KernelHybridSkywalkMetadataResolver`
/// active), `bluetoothd` stopped crashing on `os_channel_init_ring`, resolved
/// `HWIdentifiers`, and uploaded `BCM4377B2_21.1.238.6950_PCIE_Genie_OS_USI_20221212.bin`
/// (`send image complete 0x0, size 228518, cookie 1`). Kernel
/// `AppleConvergedIPCRTIInterface::start` created Skywalk RTI interfaces `0..2`
/// and `AppleConvergedIPCUserClient` (`3`), and `bluetoothd` matched
/// `ACIPCInterfaceTransport == "skywalk"`. However, `bluetoothd` then looped
/// `Retry: 0..24 - trying to find ACIPCInterfaceTransport + IOSkywalkNexusUUID`,
/// reported `FWCrashed` (`-PCIe Skywalk transport creation failed`) to
/// `audioaccessoryd`, exited, and restarted every ~10 s returning power state
/// `cafebabe` (leaving `sharingd` at `AirDrop not ready`).
///
/// Disassembly traces the exact 5-step failure chain:
/// 1. `22H390` `AppleConvergedIPCSkywalkInterface::start` (`0xfffffff008aff744`)
///    passes pool type `0` to `AppleConvergedIPCSkywalkPacketPool::withOptions`
///    (`0xfffffff008afef3c`), which dispatches via `vtable[0x80]`
///    (`0x801124ca02c78dc0`, PAC diversifier `0x24ca`, fileoff `0x2c78dc0`) to
///    `IOSkywalkPacketBufferPool::initWith...` (`0xfffffff009c7cdc0`).
/// 2. `IOSkywalkPacketBufferPool::initWith...` (`0xfffffff009c7ced8`) sets
///    `kbi_flags |= 1` when `type == 0` (`utun` and `ipsec` kpipe callers at
///    `0xfffffff0080e82f0` and `0xfffffff0080f1234` also set `kbi_flags = 0x41`).
/// 3. `22H390` `kern_pbufpool_create` (`0xfffffff00845d3e8..0xfffffff00845d3f4`,
///    fileoff `0x14593e8..0x14593f4`) computes `w19 = (kbi_flags & 1) ? 1 : 2`
///    via `cinc w19, w8, eq` (`0x1a881513`) and passes `x1 = x19, x2 = x19` at
///    `0xfffffff00845d5c8..0xfffffff00845d5cc` to `pp_region_params_init`
///    (`0xfffffff008458d34`), populating `pp->pp_md_type = 1, pp->pp_md_subtype = 1`
///    (`+0xc0/+0xc4`, `srp_c_obj_size = 0x88`).
///    In contrast, `24B156` `kern_pbufpool_create` (`0xfffffff00a8770ac..0xfffffff00a8770b0`)
///    unconditionally passes `mov w1, #2; mov w2, #2` (`srp_c_obj_size = 0x100`).
/// 4. Round 4's `KernelHybridSkywalkMetadataResolver` promoted `nxdom.upipe`,
///    `nxdom.kpipe`, `nxdom.monitor`, and `srp_array[9, 18, 19, 20]` to `(2, 2)`,
///    while noting `0xfffffff00845d3f4` as an unpatched follow-up hazard.
/// 5. `nxctl_alloc_provider_instance` (`0xfffffff008401de0..0xfffffff008401e00`
///    and `0xfffffff008401e54..0xfffffff008401e78`) rejects `tx_pp`/`rx_pp` with
///    `EINVAL (22)` when `nxdom->md_type (2) != pp->pp_md_type (1)`.
///    `IOSkywalkBSDClient::start` (`0xfffffff009c78704: cbnz w0, 0xfffffff009c78784`)
///    then skips `setProperty("IOSkywalkNexusUUID", uuid)` and registers the
///    service without it.
///
/// ## Semantic Fix (Single In-Place 4-Byte Edit, Zero Cave)
/// Replace `cinc wMd, wT, eq` (`0x1a881513` on `22H390`) with `mov wMd, #2`
/// (`0x52800053` on `22H390`) strictly inside `com.apple.kernel.__TEXT_EXEC,__text`,
/// matching `24B156`'s unconditional `(2, 2)` metadata type/subtype argument to
/// `pp_region_params_init` (`srp_c_obj_size = 0x100`).
///
/// ## Semantic Resolution Strategy (Zero Hardcoded Offsets)
/// 1. Locate the unique `"(init->kbi_max_frags != 0) && (init->kbi_max_frags <= UINT16_MAX)\0"`
///    assertion string in mapped Mach-O space and require exactly one `ADRP+ADD`
///    xref inside executable ranges.
/// 2. Walk backward to `ARM64.functionStart` (`PACIBSP`) and find a unique
///    `ldr wF, [x0, #0x44]; tst wF, #1; mov wT, #1; (cinc wMd, wT, eq | mov wMd, #2)`
///    sequence before the xref.
/// 3. Verify `mov x1, xMd; mov x2, xMd` appears uniquely before a `BL` to
///    `pp_region_params_init` (verified by its `cmp w1, #1; cmp w1, #2; mov wK, #0x100; mov wK, #0x88`
///    shape).
/// 4. When `LC_FILESET_ENTRY` headers are present, enforce that the patch offset
///    lies strictly inside `com.apple.kernel.__TEXT_EXEC,__text`.
/// 5. Fail closed on `24B156`-style kernels where the `kbi_flags & 1` branch has
///    already been removed.
public struct KernelHybridSkywalkPbufpoolResolver: Sendable {
    public static let name = "kernel-hybrid-skywalk-pbufpool"

    private static let kbiMaxFragsAnchor =
        "(init->kbi_max_frags != 0) && (init->kbi_max_frags <= UINT16_MAX)"
    private static let movWImm1Base: UInt32 = 0x5280_0020 // MOVZ Wd, #1
    private static let movWImm2Base: UInt32 = 0x5280_0040 // MOVZ Wd, #2
    private static let ldrWX0Off44Base: UInt32 = 0xB940_4400 // LDR Wt, [X0, #0x44]
    private static let tstWImm1Base: UInt32 = 0x7200_001F // ANDS WZR, Wn, #1
    private static let csincNEBase: UInt32 = 0x1A80_1400 // CSINC Wd, Wn, Wm, NE (CINC Wd, Wn, EQ)
    private static let movX1Base: UInt32 = 0xAA00_03E1 // ORR X1, XZR, Xm
    private static let movX2Base: UInt32 = 0xAA00_03E2 // ORR X2, XZR, Xm
    private static let movW100Base: UInt32 = 0x5280_2000 // MOVZ Wd, #0x100
    private static let movW88Base: UInt32 = 0x5280_1100 // MOVZ Wd, #0x88
    private static let lcFilesetEntry: UInt32 = 0x8000_0035
    private static let lcSegment64: UInt32 = 0x19

    public init() {}

    public func resolve(in image: BinaryImage) throws -> [PatchRecord] {
        let layout = try MachOLayout(image: image)
        guard !layout.executableFileRanges.isEmpty else {
            throw PatchfinderError.missingAnchor("executable text ranges")
        }

        let needle = Data(Self.kbiMaxFragsAnchor.utf8) + Data([0])
        var stringOffsets: [UInt64] = []
        var searchStart = image.data.startIndex
        while let range = image.data.range(of: needle, in: searchStart..<image.data.endIndex) {
            let fileOffset = UInt64(range.lowerBound - image.data.startIndex)
            if layout.virtualAddress(forFileOffset: fileOffset) != nil {
                stringOffsets.append(fileOffset)
            }
            searchStart = range.lowerBound + 1
        }
        guard stringOffsets.count == 1, let stringOffset = stringOffsets.first else {
            throw stringOffsets.isEmpty
                ? PatchfinderError.missingAnchor(Self.kbiMaxFragsAnchor)
                : PatchfinderError.ambiguousCandidate(
                    "\(Self.name).kbi-max-frags-string",
                    offsets: stringOffsets
                )
        }

        let refs = try layout.adrpAddReferences(toFileOffset: stringOffset)
        guard refs.count == 1, let ref = refs.first else {
            throw refs.isEmpty
                ? PatchfinderError.missingAnchor("ADRP+ADD xref to \(Self.kbiMaxFragsAnchor)")
                : PatchfinderError.ambiguousCandidate(
                    "\(Self.name).kbi-max-frags-xref",
                    offsets: refs.map(\.adrpOffset)
                )
        }

        guard let funcStart = ARM64.functionStart(
            beforeOrAt: ref.adrpOffset,
            in: image,
            layout: layout,
            limit: 0x600
        ) else {
            throw PatchfinderError.missingAnchor("kern_pbufpool_create function start")
        }
        guard ref.adrpOffset >= funcStart + 16 else {
            throw PatchfinderError.noCandidate("kern_pbufpool_create body too short before anchor")
        }

        let kernelTextRange = try Self.kernelTextExecTextRange(in: image)

        var candidates: [(offset: UInt64, flagsReg: UInt32, tmpReg: UInt32, mdReg: UInt32, original: UInt32, replacement: UInt32)] = []
        let lastStart = ref.adrpOffset - 16
        var cursor = funcStart
        while cursor <= lastStart {
            if let match = try matchKbiFlagsMetadataSequence(at: cursor, in: image) {
                candidates.append(match)
            }
            cursor += 4
        }

        guard candidates.count == 1, let match = candidates.first else {
            if candidates.isEmpty {
                throw PatchfinderError.noCandidate(
                    "kern_pbufpool_create kbi_flags metadata-type selection not found"
                )
            }
            throw PatchfinderError.ambiguousCandidate(
                "\(Self.name).md-type-default",
                offsets: candidates.map(\.offset)
            )
        }

        guard layout.executableFileRanges.contains(where: { $0.contains(match.offset) }) else {
            throw PatchfinderError.noCandidate(
                "kern_pbufpool_create patch site \(match.offset.hex) is outside executable range"
            )
        }
        if let kernelTextRange {
            guard kernelTextRange.contains(match.offset),
                  kernelTextRange.contains(match.offset + 3)
            else {
                throw PatchfinderError.noCandidate(
                    "kern_pbufpool_create patch site \(match.offset.hex) is outside com.apple.kernel.__TEXT_EXEC,__text"
                )
            }
        }

        // Cross-check that wMd is uniquely forwarded as (x1, x2) into pp_region_params_init.
        let forwardSites = try findRegionParamsInitForwardSites(
            mdReg: match.mdReg,
            start: match.offset + 4,
            end: ref.adrpOffset,
            in: image,
            layout: layout
        )
        guard forwardSites.count == 1, let forwardSite = forwardSites.first else {
            if forwardSites.isEmpty {
                throw PatchfinderError.noCandidate(
                    "pp_region_params_init call forwarding w\(match.mdReg) as (x1, x2) not found"
                )
            }
            throw PatchfinderError.ambiguousCandidate(
                "\(Self.name).pp-region-params-init-call",
                offsets: forwardSites.map(\.callOffset)
            )
        }

        let record = PatchRecord(
            id: "kernel.hybrid-skywalk-pbufpool.md-type-default",
            component: "kernelcache",
            offset: match.offset,
            original: match.original,
            replacement: match.replacement,
            summary: "Force kern_pbufpool_create to pass md_type=2, md_subtype=2 to pp_region_params_init (matching 24B156 and nxdom.kpipe/upipe)",
            evidence: [
                "kbi_max_frags anchor resolved uniquely to kern_pbufpool_create at \(funcStart.hex)",
                "ldr w\(match.flagsReg), [x0, #0x44]; tst w\(match.flagsReg), #1; mov w\(match.tmpReg), #1; cinc w\(match.mdReg), w\(match.tmpReg), eq",
                "w\(match.mdReg) forwarded as (x1, x2) at \(forwardSite.movOffset.hex) to pp_region_params_init at \(forwardSite.targetOffset.hex)",
                "24B156 kern_pbufpool_create unconditionally passes mov w1, #2; mov w2, #2; prevents nxctl_alloc_provider_instance EINVAL on ACIPCBTIPipe/IOSkywalkBSDClient",
            ]
        )
        return [record]
    }

    private func matchKbiFlagsMetadataSequence(
        at offset: UInt64,
        in image: BinaryImage
    ) throws -> (offset: UInt64, flagsReg: UInt32, tmpReg: UInt32, mdReg: UInt32, original: UInt32, replacement: UInt32)? {
        // Expected sequence in 22H390 kern_pbufpool_create(init, ppp, ...):
        //   +0x00: ldr  wF,  [x0, #0x44]     ; kbi->kbi_flags
        //   +0x04: tst  wF,  #1              ; bit 0 (quantum/raw pool type 0, kpipe)
        //   +0x08: movz wT,  #1              ; NEXUS_META_TYPE_QUANTUM (1)
        //   +0x0c: cinc wMd, wT, eq          ; (kbi_flags & 1) ? 1 : 2   (clean)
        //       or movz wMd, #2              ; always 2                  (patched)
        let w0 = try image.readUInt32(at: offset)
        guard (w0 & 0xFFFF_FFE0) == Self.ldrWX0Off44Base else { return nil }
        let flagsReg = w0 & 0x1F
        guard flagsReg < 31 else { return nil }

        let w1 = try image.readUInt32(at: offset + 4)
        guard w1 == (Self.tstWImm1Base | (flagsReg << 5)) else { return nil }

        let w2 = try image.readUInt32(at: offset + 8)
        guard (w2 & 0xFFFF_FFE0) == Self.movWImm1Base else { return nil }
        let tmpReg = w2 & 0x1F
        guard tmpReg < 31 else { return nil }

        let w3 = try image.readUInt32(at: offset + 12)
        let expectedClean = Self.csincNEBase | (tmpReg << 16) | (tmpReg << 5)
        let mdReg: UInt32
        if (w3 & 0xFFFF_FFE0) == expectedClean {
            mdReg = w3 & 0x1F
        } else if (w3 & 0xFFFF_FFE0) == Self.movWImm2Base {
            mdReg = w3 & 0x1F
        } else {
            return nil
        }
        guard mdReg < 31, mdReg != flagsReg else { return nil }

        return (
            offset: offset + 12,
            flagsReg: flagsReg,
            tmpReg: tmpReg,
            mdReg: mdReg,
            original: expectedClean | mdReg,
            replacement: Self.movWImm2Base | mdReg
        )
    }

    private func findRegionParamsInitForwardSites(
        mdReg: UInt32,
        start: UInt64,
        end: UInt64,
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> [(movOffset: UInt64, callOffset: UInt64, targetOffset: UInt64)] {
        guard end >= start + 12 else { return [] }
        let movX1 = Self.movX1Base | (mdReg << 16)
        let movX2 = Self.movX2Base | (mdReg << 16)
        var results: [(movOffset: UInt64, callOffset: UInt64, targetOffset: UInt64)] = []
        var cursor = start
        while cursor + 12 <= end {
            let w0 = try image.readUInt32(at: cursor)
            let w1 = try image.readUInt32(at: cursor + 4)
            if w0 == movX1, w1 == movX2 {
                // Allow up to 4 instructions between mov x2, xMd and bl pp_region_params_init.
                var blCursor = cursor + 8
                let blLimit = min(cursor + 24, end)
                while blCursor + 4 <= blLimit {
                    let insn = try image.readUInt32(at: blCursor)
                    if let callVA = layout.virtualAddress(forFileOffset: blCursor),
                       let targetVA = ARM64.branchLinkTarget(instruction: insn, at: callVA),
                       let targetFO = layout.fileOffset(forVirtualAddress: targetVA),
                       try looksLikeRegionParamsInit(at: targetFO, in: image)
                    {
                        results.append((movOffset: cursor, callOffset: blCursor, targetOffset: targetFO))
                        break
                    }
                    blCursor += 4
                }
            }
            cursor += 4
        }
        return results
    }

    private func looksLikeRegionParamsInit(at offset: UInt64, in image: BinaryImage) throws -> Bool {
        // Verify pp_region_params_init maps md_type 1 -> 0x88 and 2 -> 0x100 near entry.
        let scanEnd = min(offset + 0x60, UInt64(image.data.count))
        guard scanEnd >= offset + 4 else { return false }
        var sawCmp1 = false
        var sawCmp2 = false
        var sawObj100 = false
        var sawObj88 = false
        var cursor = offset
        while cursor + 4 <= scanEnd {
            let w = try image.readUInt32(at: cursor)
            if w == 0x7100_043F { sawCmp1 = true } // cmp w1, #1
            if w == 0x7100_083F { sawCmp2 = true } // cmp w1, #2
            if (w & 0xFFFF_FFE0) == Self.movW100Base { sawObj100 = true } // mov wK, #0x100
            if (w & 0xFFFF_FFE0) == Self.movW88Base { sawObj88 = true } // mov wK, #0x88
            cursor += 4
        }
        return sawCmp1 && sawCmp2 && sawObj100 && sawObj88
    }

    private static func kernelTextExecTextRange(in image: BinaryImage) throws -> Range<UInt64>? {
        guard image.data.count >= 32 else { return nil }
        let ncmds = try image.readUInt32(at: 16)
        var off: UInt64 = 32
        var sawFileset = false
        for _ in 0..<ncmds {
            guard off + 8 <= UInt64(image.data.count) else { break }
            let cmd = try image.readUInt32(at: off)
            let cmdsize = UInt64(try image.readUInt32(at: off + 4))
            guard cmdsize >= 8, off + cmdsize <= UInt64(image.data.count) else { break }
            if cmd == lcFilesetEntry {
                sawFileset = true
                guard cmdsize >= 32 else {
                    throw PatchfinderError.noCandidate("truncated LC_FILESET_ENTRY")
                }
                let entryFileOffset = try image.readUInt64(at: off + 16)
                let entryNameOffset = UInt64(try image.readUInt32(at: off + 24))
                guard entryNameOffset < cmdsize else {
                    throw PatchfinderError.noCandidate("invalid LC_FILESET_ENTRY name offset")
                }
                let name = try readCString(at: off + entryNameOffset, maxEnd: off + cmdsize, in: image)
                if name == "com.apple.kernel" {
                    return try parseKernelTextSection(at: entryFileOffset, in: image)
                }
            }
            off += cmdsize
        }
        if sawFileset {
            throw PatchfinderError.missingAnchor("com.apple.kernel LC_FILESET_ENTRY")
        }
        return nil
    }

    private static func parseKernelTextSection(
        at machOOffset: UInt64,
        in image: BinaryImage
    ) throws -> Range<UInt64> {
        guard machOOffset + 32 <= UInt64(image.data.count) else {
            throw PatchfinderError.noCandidate("truncated com.apple.kernel Mach-O header")
        }
        let ncmds = try image.readUInt32(at: machOOffset + 16)
        var off = machOOffset + 32
        for _ in 0..<ncmds {
            guard off + 8 <= UInt64(image.data.count) else { break }
            let cmd = try image.readUInt32(at: off)
            let cmdsize = UInt64(try image.readUInt32(at: off + 4))
            guard cmdsize >= 8, off + cmdsize <= UInt64(image.data.count) else { break }
            if cmd == lcSegment64, cmdsize >= 72 {
                let segName = try readFixedName(at: off + 8, length: 16, in: image)
                if segName == "__TEXT_EXEC" {
                    let nsects = try image.readUInt32(at: off + 64)
                    var sectOff = off + 72
                    for _ in 0..<nsects {
                        guard sectOff + 80 <= off + cmdsize else {
                            throw PatchfinderError.noCandidate("truncated __TEXT_EXEC section header")
                        }
                        let sectName = try readFixedName(at: sectOff, length: 16, in: image)
                        if sectName == "__text" {
                            let size = try image.readUInt64(at: sectOff + 40)
                            let fileOff = UInt64(try image.readUInt32(at: sectOff + 48))
                            return fileOff..<(fileOff + size)
                        }
                        sectOff += 80
                    }
                }
            }
            off += cmdsize
        }
        throw PatchfinderError.missingAnchor("com.apple.kernel.__TEXT_EXEC,__text section")
    }

    private static func readCString(at offset: UInt64, maxEnd: UInt64, in image: BinaryImage) throws -> String {
        var bytes: [UInt8] = []
        var cursor = offset
        while cursor < maxEnd {
            let b = image.data[image.data.startIndex + Int(cursor)]
            if b == 0 { break }
            bytes.append(b)
            cursor += 1
        }
        return String(decoding: bytes, as: UTF8.self)
    }

    private static func readFixedName(at offset: UInt64, length: Int, in image: BinaryImage) throws -> String {
        let start = image.data.startIndex + Int(offset)
        let slice = image.data[start..<(start + length)]
        let trimmed = slice.prefix { $0 != 0 }
        return String(decoding: trimmed, as: UTF8.self)
    }
}
