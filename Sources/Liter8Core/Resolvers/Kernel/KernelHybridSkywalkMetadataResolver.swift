import Foundation

/// Aligns `22H390` Skywalk nexus and packet-metadata type/subtype declarations
/// with the `24B156` `libsystem_kernel.dylib` `_os_channel_init_ring` contract
/// (`csm_md_type == 2`, `csm_md_subtype == 2`).
///
/// ## Observed `22H390` vs `24B156` Binary & Crash Evidence
/// - After Round 3 (`KernelHybridSkywalkSchemaResolver`) aligned the channel
///   schema version (`18 -> 19`) and `+0x10` field shift, 180 of 196 (`91.8%`)
///   `2026-12-19-13*` `.ips` crash logs on `iPhone11,6` (`d331pap`) trapped in
///   `24B156` `libsystem_kernel.dylib` `_os_channel_init_ring`:
///   - 148 crashes (`pc = +0x6e4`, `x8 = 1`, `"Metadata subtype unknown"`):
///     `MobileSafari`, `AppStore`/`appstored`, `Discord`, `SpringBoard`,
///     `networkserviceproxy`, `apsd`, `geod`, `mDNSResponder`, `cloudd`, `akd`,
///     `amsaccountsd`, `appleaccountd`, `trustd`, `remoted`, `replicatord`,
///     `intelligenceflowd`, `remotepairingdeviced`, and others.
///   - 32 crashes (`pc = +0x6c0`, `x8 = 1`, `"Metadata type unknown"`):
///     `bluetoothd` (16x) and `identityservicesd` (16x).
/// - `24B156` `_os_channel_init_ring` (`0x23cbd2600..0x23cbd26e4`) requires:
///   - `csm_md_type` (`[x10, #0x150]`) `== 2` (`NEXUS_META_TYPE_PACKET`),
///   - `csm_md_subtype` (`[x10, #0x154]`) `== 2` (`NEXUS_META_SUBTYPE_RAW`).
/// - Diffing `22H390` vs `24B156` kernelcaches identifies three exact mismatches:
///   1. `nx_fsw_prov_params_adjust_cb` (1 edit): `22H390` overrides
///      `flowswitch`'s `nxp_md_subtype` from `2` down to `1` (`mov w9, #1` ->
///      `mov w9, #2`). `24B156` removed that override entirely, keeping
///      `flowswitch` at `(2, 2)`. The adjacent `sk_stats_flow_switch` size
///      (`0xc40` vs `0xc50`) is intentionally left unchanged because it controls
///      a separate kernel/tool stats struct layout.
///   2. `nxdom` descriptors for `upipe` (`type = 0`), `kpipe` (`type = 1`), and
///      `monitor` (`type = 4`) (6 edits): `22H390` initializes `+0x1c/+0x20` to
///      `(1, 1)` while `24B156` sets `upipe` and `kpipe` to `(2, 2)` (and
///      removed `monitor`). `nx_dom_prov_attach` accepts `1...2` for both fields.
///   3. `srp_array` default Skywalk region-parameter table entries `[9]` (`umd`),
///      `[18]` (`kmd`), `[19]` (`rxkmd`), and `[20]` (`txkmd`) (8 edits):
///      `22H390` initializes `+0x38/+0x3c` to `(1, 1)` while `24B156` sets all
///      four to `(2, 2)`.
/// - Safety: In `22H390` `pp_region_params_init`, switching `md_type` from `1`
///   to `2` automatically promotes `srp_c_obj_size` from `0x88` to `0x100` (256
///   bytes, matching `24B156`), keeping `24B156` packet-metadata reads (e.g.
///   `_os_packet_get_next_buflet` at `+0x9a`) in bounds.
///
/// ## Semantic Resolution Strategy (Zero Hardcoded Offsets)
/// 1. Locate `"sk_max_flows > 0 && sk_max_flows <= NX_FLOWADV_MAX\0"`, walk its
///    `ADRP+ADD` xrefs back to `PACIBSP`, and require a unique
///    `ldr xT, [x2]; mov wV, #1/#2; str wV, [xT]; ldr xT2, [x2, #8];
///    mov wV2, #imm16; str wV2, [xT2]` sequence.
/// 2. Locate `nx_dom_prov_attach` uniquely via its `type < 5`,
///    `(md_type - 1) < 2`, `(md_subtype - 1) < 2` validation sequence, require
///    exact 5 `BL` callers in one registration window, resolve each `x0`
///    `nxdom` pointer via `MachOLayout`, verify magic/types `{0..4}` and
///    `netif`/`fsw` already `(2, 2)`, and update `upipe`, `kpipe`, and `monitor`.
/// 3. Locate `srp_array` uniquely via `ADRP+ADD` followed by `ADD xE, xR, #0x7e0`
///    (`28 * 0x48`) and a `0x48`-stride copy loop, require one shared table VA
///    across all matching sites, verify entry indices `0..<28`, magic on target
///    entries `[9, 18, 19, 20]`, and `(0, 0)` on all other 24 entries.
/// 4. Enforce all-or-nothing clean vs already-patched consistency across all 15
///    4-byte edits, rejecting mixed states and `24B156`-style kernels.
public struct KernelHybridSkywalkMetadataResolver: Sendable {
    public static let name = "kernel-hybrid-skywalk-metadata"

    private static let skMaxFlowsAnchor = "sk_max_flows > 0 && sk_max_flows <= NX_FLOWADV_MAX"
    private static let nxdomMagic: UInt32 = 0x1190_0000
    private static let srpEntryCount = 28
    private static let srpEntryStride: UInt64 = 0x48
    private static let srpTableSize: UInt32 = 0x7E0 // 28 * 0x48
    private static let srpMetadataMagic: UInt32 = 0x0090_0000
    private static let srpTargets: [(index: Int, label: String)] = [
        (9, "umd"),
        (18, "kmd"),
        (19, "rxkmd"),
        (20, "txkmd"),
    ]
    private static let nxdomTargets: [(type: UInt32, label: String)] = [
        (0, "upipe"),
        (1, "kpipe"),
        (4, "monitor"),
    ]

    private static let metaTypeQuantum: UInt32 = 1
    private static let metaTypePacket: UInt32 = 2
    private static let movWImm1Base: UInt32 = 0x5280_0020 // MOVZ Wd, #1
    private static let movWImm2Base: UInt32 = 0x5280_0040 // MOVZ Wd, #2

    private enum MetadataState: Equatable {
        case clean
        case patched
    }

    private struct EditSpec {
        let id: String
        let offset: UInt64
        let state: MetadataState
        let original: UInt32
        let replacement: UInt32
        let summary: String
        let evidence: [String]
    }

    public init() {}

    public func resolve(in image: BinaryImage) throws -> [PatchRecord] {
        let layout = try MachOLayout(image: image)
        guard !layout.executableFileRanges.isEmpty else {
            throw PatchfinderError.missingAnchor("executable text ranges")
        }

        let fswEdit = try resolveFswMdSubtypeEdit(in: image, layout: layout)
        let nxdomEdits = try resolveNxdomEdits(in: image, layout: layout)
        let srpEdits = try resolveSrpArrayEdits(in: image, layout: layout)

        let allEdits = [fswEdit] + nxdomEdits + srpEdits
        guard allEdits.count == 15 else {
            throw PatchfinderError.noCandidate(
                "expected 15 Skywalk metadata edits, found \(allEdits.count)"
            )
        }

        let states = Set(allEdits.map(\.state))
        guard states.count == 1 else {
            throw PatchfinderError.noCandidate(
                "mixed Skywalk metadata state across resolved edits"
            )
        }

        var seenOffsets = Set<UInt64>()
        var records: [PatchRecord] = []
        records.reserveCapacity(allEdits.count)
        for edit in allEdits {
            guard seenOffsets.insert(edit.offset).inserted else {
                throw PatchfinderError.overlappingPatches(offset: edit.offset)
            }
            records.append(PatchRecord(
                id: edit.id,
                component: "kernelcache",
                offset: edit.offset,
                original: edit.original,
                replacement: edit.replacement,
                summary: edit.summary,
                evidence: edit.evidence
            ))
        }
        return records
    }

    // MARK: - 1. flowswitch md_subtype override in nx_fsw_prov_params_adjust_cb

    private func resolveFswMdSubtypeEdit(
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> EditSpec {
        let needle = Data(Self.skMaxFlowsAnchor.utf8) + Data([0])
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
                ? PatchfinderError.missingAnchor(Self.skMaxFlowsAnchor)
                : PatchfinderError.ambiguousCandidate(
                    "\(Self.name).sk-max-flows-string",
                    offsets: stringOffsets
                )
        }

        let refs = try layout.adrpAddReferences(toFileOffset: stringOffset)
        guard !refs.isEmpty else {
            throw PatchfinderError.missingAnchor("ADRP+ADD xref to \(Self.skMaxFlowsAnchor)")
        }

        var visitedFunctions = Set<UInt64>()
        var candidates: [EditSpec] = []
        for ref in refs {
            guard let funcStart = ARM64.functionStart(
                beforeOrAt: ref.adrpOffset,
                in: image,
                layout: layout,
                limit: 0x400
            ) else {
                continue
            }
            guard visitedFunctions.insert(funcStart).inserted else { continue }
            guard ref.adrpOffset >= funcStart + 24 else { continue }

            let lastStart = ref.adrpOffset - 24
            var cursor = funcStart
            while cursor <= lastStart {
                if let edit = try matchFswMdSubtypeSequence(at: cursor, in: image) {
                    candidates.append(edit)
                }
                cursor += 4
            }
        }

        guard candidates.count == 1, let match = candidates.first else {
            if candidates.isEmpty {
                throw PatchfinderError.noCandidate(
                    "nx_fsw_prov_params_adjust_cb md_subtype override not found"
                )
            }
            throw PatchfinderError.ambiguousCandidate(
                "\(Self.name).fsw-md-subtype",
                offsets: candidates.map(\.offset)
            )
        }
        return match
    }

    private func matchFswMdSubtypeSequence(
        at offset: UInt64,
        in image: BinaryImage
    ) throws -> EditSpec? {
        // Expected ABI sequence in nx_fsw_prov_params_adjust_cb(nx, p, cb_args):
        //   +0x00: ldr  xT,  [x2]        ; &nxp->nxp_md_subtype
        //   +0x04: movz wV,  #1 or #2    ; NEXUS_META_SUBTYPE_PAYLOAD (1) -> RAW (2)
        //   +0x08: str  wV,  [xT]
        //   +0x0c: ldr  xT2, [x2, #8]    ; &nxp_stats_size
        //   +0x10: movz wV2, #imm16      ; sizeof(struct sk_stats_flow_switch) (>= 0x800)
        //   +0x14: str  wV2, [xT2]
        let w0 = try image.readUInt32(at: offset)
        guard (w0 & 0xFFFF_FFE0) == 0xF940_0040 else { return nil }
        let rt = w0 & 0x1F
        guard rt < 31 else { return nil }

        let w1 = try image.readUInt32(at: offset + 4)
        let movBase = w1 & 0xFFFF_FFE0
        let state: MetadataState
        if movBase == Self.movWImm1Base {
            state = .clean
        } else if movBase == Self.movWImm2Base {
            state = .patched
        } else {
            return nil
        }
        let rv = w1 & 0x1F
        guard rv < 31, rv != rt else { return nil }

        let w2 = try image.readUInt32(at: offset + 8)
        guard w2 == (0xB900_0000 | (rt << 5) | rv) else { return nil }

        let w3 = try image.readUInt32(at: offset + 12)
        guard (w3 & 0xFFFF_FFE0) == 0xF940_0440 else { return nil }
        let rt2 = w3 & 0x1F
        guard rt2 < 31 else { return nil }

        let w4 = try image.readUInt32(at: offset + 16)
        guard (w4 & 0xFFE0_0000) == 0x5280_0000 else { return nil }
        let rv2 = w4 & 0x1F
        let statsImm = (w4 >> 5) & 0xFFFF
        guard rv2 < 31, rv2 != rt2, statsImm >= 0x800 else { return nil }

        let w5 = try image.readUInt32(at: offset + 20)
        guard w5 == (0xB900_0000 | (rt2 << 5) | rv2) else { return nil }

        return EditSpec(
            id: "kernel.hybrid-skywalk-metadata.fsw-md-subtype",
            offset: offset + 4,
            state: state,
            original: Self.movWImm1Base | rv,
            replacement: Self.movWImm2Base | rv,
            summary: "Set flowswitch nxp_md_subtype override to NEXUS_META_SUBTYPE_RAW (2) to match 24B156 os_channel_init_ring",
            evidence: [
                "sk_max_flows anchor resolved uniquely to nx_fsw_prov_params_adjust_cb",
                "w\(rv) written via *x2 followed by stats size \(statsImm.hex) written via *(x2+8)",
                "24B156 removes this override, leaving flowswitch at (2, 2)",
            ]
        )
    }

    // MARK: - 2. nxdom metadata type/subtype (upipe, kpipe, monitor)

    private func resolveNxdomEdits(
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> [EditSpec] {
        let attachEntry = try locateNxDomProvAttachEntry(in: image, layout: layout)
        guard let attachVA = layout.virtualAddress(forFileOffset: attachEntry) else {
            throw PatchfinderError.invalidFixture(
                "nx_dom_prov_attach entry \(attachEntry.hex) has no virtual address"
            )
        }

        var callers: [UInt64] = []
        for range in layout.executableFileRanges {
            guard range.upperBound >= range.lowerBound + 4 else { continue }
            var cursor = (range.lowerBound + 3) & ~UInt64(3)
            let last = range.upperBound - 4
            while cursor <= last {
                let word = try image.readUInt32(at: cursor)
                if let callerVA = layout.virtualAddress(forFileOffset: cursor),
                   ARM64.branchLinkTarget(instruction: word, at: callerVA) == attachVA
                {
                    callers.append(cursor)
                }
                cursor += 4
            }
        }

        guard callers.count == 5 else {
            throw callers.isEmpty
                ? PatchfinderError.missingAnchor("BL callers to nx_dom_prov_attach")
                : PatchfinderError.ambiguousCandidate(
                    "\(Self.name).nxdom-attach-callers",
                    offsets: callers
                )
        }

        guard let minCaller = callers.min(), let maxCaller = callers.max(), maxCaller - minCaller <= 0x100 else {
            throw PatchfinderError.noCandidate(
                "nx_dom_prov_attach callers are not grouped in a single registration routine"
            )
        }

        var domainsByType: [UInt32: UInt64] = [:]
        for caller in callers {
            let domainVA = try resolveX0ArgumentBeforeCall(at: caller, in: image, layout: layout)
            guard let domainOffset = layout.fileOffset(forVirtualAddress: domainVA),
                  domainOffset + 0x24 <= UInt64(image.count)
            else {
                throw PatchfinderError.invalidFixture(
                    "nxdom pointer \(domainVA.hex) is out of mapped bounds"
                )
            }

            let magic = try image.readUInt32(at: domainOffset + 0x14)
            guard magic == Self.nxdomMagic else {
                throw PatchfinderError.noCandidate(
                    "unexpected nxdom magic \(magic.hex) at \(domainOffset.hex)"
                )
            }

            let domainType = try image.readUInt32(at: domainOffset + 0x18)
            guard domainType < 5, domainsByType[domainType] == nil else {
                throw PatchfinderError.noCandidate(
                    "unexpected or duplicate nxdom type \(domainType) at \(domainOffset.hex)"
                )
            }
            domainsByType[domainType] = domainOffset
        }

        guard Set(domainsByType.keys) == Set([0, 1, 2, 3, 4]) else {
            throw PatchfinderError.noCandidate("incomplete nxdom type set")
        }

        // netif (type 2) and flowswitch (type 3) must already declare (2, 2).
        for packetDomainType in [UInt32(2), UInt32(3)] {
            let offset = domainsByType[packetDomainType]!
            let mdType = try image.readUInt32(at: offset + 0x1C)
            let mdSubtype = try image.readUInt32(at: offset + 0x20)
            guard mdType == Self.metaTypePacket && mdSubtype == Self.metaTypePacket else {
                throw PatchfinderError.noCandidate(
                    "expected nxdom type \(packetDomainType) to already have md=(2,2), got (\(mdType),\(mdSubtype))"
                )
            }
        }

        var edits: [EditSpec] = []
        for target in Self.nxdomTargets {
            let offset = domainsByType[target.type]!
            let mdType = try image.readUInt32(at: offset + 0x1C)
            let mdSubtype = try image.readUInt32(at: offset + 0x20)
            let state: MetadataState
            if mdType == Self.metaTypeQuantum && mdSubtype == Self.metaTypeQuantum {
                state = .clean
            } else if mdType == Self.metaTypePacket && mdSubtype == Self.metaTypePacket {
                state = .patched
            } else {
                throw PatchfinderError.noCandidate(
                    "unexpected nxdom \(target.label) metadata (\(mdType),\(mdSubtype)) at \(offset.hex)"
                )
            }

            edits.append(EditSpec(
                id: "kernel.hybrid-skywalk-metadata.nxdom.\(target.label).md-type",
                offset: offset + 0x1C,
                state: state,
                original: Self.metaTypeQuantum,
                replacement: Self.metaTypePacket,
                summary: "Set \(target.label) nxdom md_type to NEXUS_META_TYPE_PACKET (2)",
                evidence: [
                    "nx_dom_prov_attach caller table matched 5 domains with magic \(Self.nxdomMagic.hex)",
                    "24B156 promotes upipe/kpipe to (2, 2) and requires md_type == 2 in os_channel_init_ring",
                ]
            ))
            edits.append(EditSpec(
                id: "kernel.hybrid-skywalk-metadata.nxdom.\(target.label).md-subtype",
                offset: offset + 0x20,
                state: state,
                original: Self.metaTypeQuantum,
                replacement: Self.metaTypePacket,
                summary: "Set \(target.label) nxdom md_subtype to NEXUS_META_SUBTYPE_RAW (2)",
                evidence: [
                    "nx_dom_prov_attach caller table matched 5 domains with magic \(Self.nxdomMagic.hex)",
                    "24B156 promotes upipe/kpipe to (2, 2) and requires md_subtype == 2 in os_channel_init_ring",
                ]
            ))
        }
        return edits
    }

    private func locateNxDomProvAttachEntry(
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> UInt64 {
        var matches: [UInt64] = []
        for range in layout.executableFileRanges {
            guard range.upperBound >= range.lowerBound + 44 else { continue }
            var cursor = (range.lowerBound + 3) & ~UInt64(3)
            let last = range.upperBound - 44
            while cursor <= last {
                if try matchesNxDomValidationBlock(at: cursor, in: image) {
                    if let entry = ARM64.functionStart(
                        beforeOrAt: cursor,
                        in: image,
                        layout: layout,
                        limit: 0x200
                    ) {
                        matches.append(entry)
                    }
                }
                cursor += 4
            }
        }

        let unique = Array(Set(matches)).sorted()
        guard unique.count == 1, let entry = unique.first else {
            if unique.isEmpty {
                throw PatchfinderError.missingAnchor("nx_dom_prov_attach bounds-check block")
            }
            throw PatchfinderError.ambiguousCandidate(
                "\(Self.name).nx-dom-prov-attach",
                offsets: unique
            )
        }
        return entry
    }

    private func matchesNxDomValidationBlock(
        at offset: UInt64,
        in image: BinaryImage
    ) throws -> Bool {
        // nx_dom_prov_attach(struct nxdom *dom):
        //   ldr  wA, [x0, #0x18]; cmp wA, #5; b.hs panic
        //   ldr  wB, [x0, #0x1c]; sub wB, wB, #1; cmp wB, #2; b.hs panic
        //   ldr  wC, [x0, #0x20]; sub wC, wC, #1; cmp wC, #2; b.hs panic
        let w0 = try image.readUInt32(at: offset)
        guard (w0 & 0xFFFF_FFE0) == 0xB940_1800 else { return false }
        let rA = w0 & 0x1F
        guard rA < 31 else { return false }
        guard try image.readUInt32(at: offset + 4) == (0x7100_141F | (rA << 5)) else { return false }
        guard (try image.readUInt32(at: offset + 8) & 0xFF00_001F) == 0x5400_0002 else { return false }

        let w3 = try image.readUInt32(at: offset + 12)
        guard (w3 & 0xFFFF_FFE0) == 0xB940_1C00 else { return false }
        let rB = w3 & 0x1F
        guard rB < 31 else { return false }
        guard try image.readUInt32(at: offset + 16) == (0x5100_0400 | (rB << 5) | rB) else { return false }
        guard try image.readUInt32(at: offset + 20) == (0x7100_081F | (rB << 5)) else { return false }
        guard (try image.readUInt32(at: offset + 24) & 0xFF00_001F) == 0x5400_0002 else { return false }

        let w7 = try image.readUInt32(at: offset + 28)
        guard (w7 & 0xFFFF_FFE0) == 0xB940_2000 else { return false }
        let rC = w7 & 0x1F
        guard rC < 31 else { return false }
        guard try image.readUInt32(at: offset + 32) == (0x5100_0400 | (rC << 5) | rC) else { return false }
        guard try image.readUInt32(at: offset + 36) == (0x7100_081F | (rC << 5)) else { return false }
        guard (try image.readUInt32(at: offset + 40) & 0xFF00_001F) == 0x5400_0002 else { return false }
        return true
    }

    private func resolveX0ArgumentBeforeCall(
        at callOffset: UInt64,
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> UInt64 {
        guard callOffset >= 8 else {
            throw PatchfinderError.missingAnchor("ADRP+ADD x0 before BL at \(callOffset.hex)")
        }
        let earliest = callOffset >= 24 ? callOffset - 24 : 0
        // Locate the ADD X0, X0, #imm closest to this BL, stopping at any prior
        // BL so an earlier call's x0 setup cannot leak across call boundaries.
        var addOffset: UInt64?
        var cursor = callOffset - 4
        while cursor >= earliest {
            let word = try image.readUInt32(at: cursor)
            if (word & 0xFC00_0000) == 0x9400_0000 {
                break
            }
            // ADD X0, X0, #imm (64-bit, shift 0 or 12)
            if (word & 0xFF80_03FF) == 0x9100_0000 {
                addOffset = cursor
                break
            }
            if cursor == earliest { break }
            cursor -= 4
        }
        guard let foundAddOffset = addOffset, foundAddOffset >= 4 else {
            throw PatchfinderError.missingAnchor("ADRP+ADD x0 before BL at \(callOffset.hex)")
        }
        let addWord = try image.readUInt32(at: foundAddOffset)

        // Pair that ADD with the nearest preceding ADRP X0 within the same
        // pre-call window (again stopping at any prior BL).
        let adrpEarliest = foundAddOffset >= 16 ? foundAddOffset - 16 : 0
        var adrpCursor = foundAddOffset - 4
        while adrpCursor >= adrpEarliest {
            let word = try image.readUInt32(at: adrpCursor)
            if (word & 0xFC00_0000) == 0x9400_0000 {
                break
            }
            if (word & 0x9F00_001F) == 0x9000_0000,
               let adrpVA = layout.virtualAddress(forFileOffset: adrpCursor)
            {
                let page = ARM64.adrpTarget(instruction: word, at: adrpVA)
                return page &+ ARM64.addImmediate(instruction: addWord)
            }
            if adrpCursor == adrpEarliest { break }
            adrpCursor -= 4
        }
        throw PatchfinderError.missingAnchor("ADRP+ADD x0 before BL at \(callOffset.hex)")
    }

    // MARK: - 3. srp_array default region params ([9], [18], [19], [20])

    private func resolveSrpArrayEdits(
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> [EditSpec] {
        var tableVAs = Set<UInt64>()
        for range in layout.executableFileRanges {
            guard range.upperBound >= range.lowerBound + 12 else { continue }
            var cursor = (range.lowerBound + 3) & ~UInt64(3)
            let last = range.upperBound - 12
            while cursor <= last {
                let w0 = try image.readUInt32(at: cursor)
                if (w0 & 0x9F00_0000) == 0x9000_0000 {
                    let reg = w0 & 0x1F
                    let w1 = try image.readUInt32(at: cursor + 4)
                    let w2 = try image.readUInt32(at: cursor + 8)
                    // ADD Xreg, Xreg, #imm; ADD Xend, Xreg, #0x7e0
                    if reg < 31,
                       (w1 & 0xFF80_03FF) == (0x9100_0000 | (reg << 5) | reg),
                       (w2 & 0xFFFF_FFE0) == (0x9100_0000 | (Self.srpTableSize << 10) | (reg << 5)),
                       (w2 & 0x1F) != reg,
                       (w2 & 0x1F) < 31,
                       let adrpVA = layout.virtualAddress(forFileOffset: cursor),
                       try hasSrpStrideLoop(after: cursor + 12, upperBound: range.upperBound, in: image)
                    {
                        let page = ARM64.adrpTarget(instruction: w0, at: adrpVA)
                        tableVAs.insert(page &+ ARM64.addImmediate(instruction: w1))
                    }
                }
                cursor += 4
            }
        }

        guard tableVAs.count == 1, let tableVA = tableVAs.first else {
            if tableVAs.isEmpty {
                throw PatchfinderError.missingAnchor("srp_array 0x7e0/0x48 copy loop")
            }
            throw PatchfinderError.ambiguousCandidate(
                "\(Self.name).srp-array",
                offsets: tableVAs.sorted()
            )
        }

        let tableSizeBytes = UInt64(Self.srpEntryCount) * Self.srpEntryStride
        guard let tableOffset = layout.fileOffset(forVirtualAddress: tableVA),
              tableOffset + tableSizeBytes <= UInt64(image.count)
        else {
            throw PatchfinderError.invalidFixture(
                "srp_array virtual address \(tableVA.hex) is out of mapped bounds"
            )
        }

        let targetByIndex = Dictionary(uniqueKeysWithValues: Self.srpTargets.map { ($0.index, $0.label) })
        var targetStates: [Int: MetadataState] = [:]
        for index in 0..<Self.srpEntryCount {
            let entryOffset = tableOffset + UInt64(index) * Self.srpEntryStride
            let entryIndex = try image.readUInt32(at: entryOffset + 0x08)
            guard entryIndex == UInt32(index) else {
                throw PatchfinderError.noCandidate(
                    "srp_array[\(index)] index mismatch: got \(entryIndex) at \(entryOffset.hex)"
                )
            }
            let mdType = try image.readUInt32(at: entryOffset + 0x38)
            let mdSubtype = try image.readUInt32(at: entryOffset + 0x3C)
            if targetByIndex[index] != nil {
                let magic = try image.readUInt32(at: entryOffset + 0x04)
                guard magic == Self.srpMetadataMagic else {
                    throw PatchfinderError.noCandidate(
                        "srp_array[\(index)] magic mismatch: got \(magic.hex)"
                    )
                }
                if mdType == Self.metaTypeQuantum && mdSubtype == Self.metaTypeQuantum {
                    targetStates[index] = .clean
                } else if mdType == Self.metaTypePacket && mdSubtype == Self.metaTypePacket {
                    targetStates[index] = .patched
                } else {
                    throw PatchfinderError.noCandidate(
                        "unexpected srp_array[\(index)] metadata (\(mdType),\(mdSubtype))"
                    )
                }
            } else if mdType != 0 || mdSubtype != 0 {
                throw PatchfinderError.noCandidate(
                    "unexpected non-zero metadata (\(mdType),\(mdSubtype)) in srp_array[\(index)]"
                )
            }
        }

        var edits: [EditSpec] = []
        for target in Self.srpTargets {
            let entryOffset = tableOffset + UInt64(target.index) * Self.srpEntryStride
            let state = targetStates[target.index]!
            edits.append(EditSpec(
                id: "kernel.hybrid-skywalk-metadata.srp.\(target.label).md-type",
                offset: entryOffset + 0x38,
                state: state,
                original: Self.metaTypeQuantum,
                replacement: Self.metaTypePacket,
                summary: "Set srp_array[\(target.index)] (\(target.label)) default md_type to NEXUS_META_TYPE_PACKET (2)",
                evidence: [
                    "srp_array resolved uniquely via 0x7e0 (28 * 0x48) copy loop",
                    "24B156 sets srp_array[9,18,19,20] to (2, 2); pp_region_params_init allocates 0x100-byte metadata objects for type 2",
                ]
            ))
            edits.append(EditSpec(
                id: "kernel.hybrid-skywalk-metadata.srp.\(target.label).md-subtype",
                offset: entryOffset + 0x3C,
                state: state,
                original: Self.metaTypeQuantum,
                replacement: Self.metaTypePacket,
                summary: "Set srp_array[\(target.index)] (\(target.label)) default md_subtype to NEXUS_META_SUBTYPE_RAW (2)",
                evidence: [
                    "srp_array resolved uniquely via 0x7e0 (28 * 0x48) copy loop",
                    "24B156 sets srp_array[9,18,19,20] to (2, 2)",
                ]
            ))
        }
        return edits
    }

    private func hasSrpStrideLoop(
        after start: UInt64,
        upperBound: UInt64,
        in image: BinaryImage
    ) throws -> Bool {
        let end = min(upperBound, start + 24 * 4)
        var cursor = start
        while cursor + 4 <= end {
            let word = try image.readUInt32(at: cursor)
            // ADD Xd, Xn, #0x48
            if (word & 0xFFC0_0000) == 0x9100_0000 && ((word >> 10) & 0xFFF) == Self.srpEntryStride {
                return true
            }
            // LDR Qt, [Xn], #0x48 (post-index 128-bit load)
            if (word & 0xFFFF_FC00) == 0x3CC4_8400 {
                return true
            }
            cursor += 4
        }
        return false
    }
}
