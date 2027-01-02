import Foundation

/// Aligns `22H390` Skywalk's `struct __user_channel_schema` version and field
/// offsets with the `24B156` `libsystem_kernel.dylib` userland ABI (`csm_ver`
/// `18 -> 19` and a `+0x10` shift starting at offset `0x118`).
///
/// ## Observed `22H390` vs `24B156` Binary Evidence
/// - Live diagnostics on `24B156` over `22H390` (`iPhone11,6` / `d331pap`) show
///   Wi-Fi `en0`, ARP/NDP, routes, and `mDNSResponder` DNS queries succeeding,
///   while userland networking (`maild`, `cloudd`, `geod`, `akd`) fails with
///   `nw_channel_create os_channel_create [12: Cannot allocate memory]`, leaving
///   zero userland channels open in `skywalkctl channel`.
/// - `24B156` `libsystem_kernel.dylib` `_os_channel_create_extended` reads:
///   - `csm_ver == 0x13` (19) at `+0x000` (mismatch triggers `brk #1`),
///   - `csm_alloc_rings` at `+0x130`, `csm_event_rings` at `+0x134`, and
///     `csm_large_alloc_rings` at `+0x138` (computing `malloc(0x48 + 0x60 * total)`),
///   - `csm_md_type` at `+0x150` and `csm_md_subtype` at `+0x154`,
///   - `csm_off[]` starting at `+0x170` (16-byte pairs).
/// - In `22H390` `ch_schema_init`, `csm_ver` is `0x12` (18) and the layout lacks
///   the new zero-initialized 16-byte field at `+0x118..+0x127`, placing
///   `csm_tx_rings`..`csm_off[0]` at `+0x118..+0x168` instead of `+0x128..+0x178`.
/// - Because `ch_schema_init` already zeros the full allocated schema region,
///   updating:
///   1. `ch_schema_init` (21 instructions: `csm_ver` `0x12 -> 0x13` and all
///      `0x118..0x168` schema references shifted `+0x10`, including bounds checks),
///   2. both inlined `ch_schema_fini` bounds checks (2 x 3 instructions), and
///   3. all four `nx_*_prov_mem_new` schema-region sizing sites (`+0x160 -> +0x170`)
///      plus the `max_rings` overflow guard (`0xffea -> 0xffe9`, keeping
///      `0x0fff_ffe9 * 16 + 0x170 <= UINT32_MAX`)
///   produces an exact 32-record in-place layout match with zero code cave.
///
/// ## Semantic Resolution Strategy (Zero Hardcoded Offsets)
/// 1. Locate `ch_schema_init` uniquely via `mov w2, #0x100` (version string copy
///    length) flanked by `add x0, xBase, #0x8`, `mov wV, #0x12/#0x13`,
///    `str wV, [xBase]`, and `add xU, xBase, #0x108; str q0, [xU]`.
/// 2. Rediscover all 21 `ch_schema_init` edits from register identity (`baseReg`,
///    `schemaPtrReg`, `txLoopPtrReg`) and the unique `addv.4s` bounds check.
/// 3. Rediscover the exact 2 inlined `ch_schema_fini` bounds checks from their
///    `add x*, xB, #0x160/#0x170`, `add x*, xB, #0x118/#0x128`, `ldr q0`,
///    `ldr w*, [xB, #0x128/#0x138]`, `addv.4s`, `uxtw #4` pattern.
/// 4. Rediscover the exact 4 `nx_*_prov_mem_new` sizing sites via
///    `lsl wT, wN, #4; add wT, wT, #0x160/#0x170` paired with a nearby `mov w*, #0x60`,
///    and the unique `mov wR, #0xffea/#0xffe9; movk wR, #0xfff, lsl #16` guard.
/// 5. Enforce all-or-nothing clean vs already-updated consistency across all 32
///    records so mixed states and incompatible kernels fail closed.
public struct KernelHybridSkywalkSchemaResolver: Sendable {
    public static let name = "kernel-hybrid-skywalk-schema"

    private static let addv4sS0V0: UInt32 = 0x4EB1_B800
    private static let movW2_0x100: UInt32 = 0x5280_2002
    private static let movW_0x60Mask: UInt32 = 0xFFFF_FFE0
    private static let movW_0x60Base: UInt32 = 0x5280_0C00

    private static let lslW4Mask: UInt32 = 0xFFFF_FC00
    private static let lslW4Base: UInt32 = 0x531C_6C00 // ubfm wD, wN, #28, #27

    private static let maxRingsCleanImm16: UInt16 = 0xFFEA
    private static let maxRingsPatchedImm16: UInt16 = 0xFFE9
    private static let movk0xFFFShift16Base: UInt32 = 0x72A1_FFE0

    private enum SchemaState: Equatable {
        case clean
        case patched

        var shift: UInt32 {
            switch self {
            case .clean: return 0
            case .patched: return 0x10
            }
        }
    }

    private struct EditSpec {
        let id: String
        let offset: UInt64
        let state: SchemaState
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

        let initAnchor = try locateChSchemaInit(in: image, layout: layout)
        let expectedState = initAnchor.versionState
        let initEdits = try resolveChSchemaInitEdits(anchor: initAnchor, in: image)
        let finiEdits = try resolveChSchemaFiniEdits(in: image, layout: layout, expectedState: expectedState)
        let sizingEdits = try resolveSizingAndMaxRingsEdits(in: image, layout: layout, expectedState: expectedState)

        let allEdits = initEdits + finiEdits + sizingEdits
        guard allEdits.count == 32 else {
            throw PatchfinderError.noCandidate(
                "expected 32 Skywalk channel schema edits, found \(allEdits.count)"
            )
        }

        let states = Set(allEdits.map(\.state))
        guard states.count == 1 else {
            throw PatchfinderError.noCandidate(
                "mixed Skywalk channel schema state across resolved instructions"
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

    // MARK: - 1. ch_schema_init

    private struct InitAnchor {
        let start: UInt64
        let end: UInt64
        let movW2Offset: UInt64
        let versionOffset: UInt64
        let versionReg: UInt32
        let baseReg: UInt32
        let versionState: SchemaState
    }

    private func locateChSchemaInit(
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> InitAnchor {
        var candidates: [InitAnchor] = []

        for range in layout.executableFileRanges {
            guard range.upperBound >= range.lowerBound + 4 else { continue }
            let startAligned = (range.lowerBound + 3) & ~UInt64(3)
            let last = range.upperBound - 4
            var cursor = startAligned

            while cursor <= last {
                if try image.readUInt32(at: cursor) == Self.movW2_0x100,
                   let anchor = try matchInitAnchor(at: cursor, in: image, layout: layout)
                {
                    candidates.append(anchor)
                }
                cursor += 4
            }
        }

        guard !candidates.isEmpty else {
            throw PatchfinderError.noCandidate("Skywalk ch_schema_init anchor")
        }
        guard candidates.count == 1, let chosen = candidates.first else {
            throw PatchfinderError.ambiguousCandidate(
                "\(Self.name).ch-schema-init",
                offsets: candidates.map(\.movW2Offset)
            )
        }
        return chosen
    }

    private func matchInitAnchor(
        at movW2Offset: UInt64,
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> InitAnchor? {
        guard movW2Offset >= 24, movW2Offset + 28 <= UInt64(image.count) else { return nil }

        // Require `add x0, xBase, #0x8` within 1..4 instructions before `mov w2, #0x100`.
        var baseReg: UInt32?
        for back in 1...4 {
            let w = try image.readUInt32(at: movW2Offset - UInt64(back * 4))
            // ADD X0, Xn, #8 -> 0x9100_2000 | (rn << 5)
            if (w & 0xFFFF_FC1F) == 0x9100_2000 {
                let rn = (w >> 5) & 0x1F
                if rn < 31 {
                    baseReg = rn
                    break
                }
            }
        }
        guard let baseReg else { return nil }

        // Require `mov wV, #0x12` or `#0x13` within 1..6 instructions before `mov w2, #0x100`
        // and `str wV, [xBase]` between that move and `mov w2, #0x100`.
        var versionInfo: (offset: UInt64, reg: UInt32, state: SchemaState)?
        for back in 1...6 {
            let off = movW2Offset - UInt64(back * 4)
            let w = try image.readUInt32(at: off)
            if (w & 0xFFFF_FFE0) == 0x5280_0240 {
                versionInfo = (off, w & 0x1F, .clean)
                break
            } else if (w & 0xFFFF_FFE0) == 0x5280_0260 {
                versionInfo = (off, w & 0x1F, .patched)
                break
            }
        }
        guard let versionInfo, versionInfo.reg < 31 else { return nil }

        let expectedVersionStore: UInt32 = 0xB900_0000 | (baseReg << 5) | versionInfo.reg
        var sawVersionStore = false
        var scan = versionInfo.offset + 4
        while scan <= movW2Offset + 4 {
            if try image.readUInt32(at: scan) == expectedVersionStore {
                sawVersionStore = true
                break
            }
            scan += 4
        }
        guard sawVersionStore else { return nil }

        // Require `bl <strlcpy>` right after `mov w2, #0x100` (1..2 instructions),
        // followed by `add xU, xBase, #0x108` and `str q0, [xU]` (uuid copy).
        var sawBL = false
        var sawUUIDCopy = false
        var uuidPtrReg: UInt32?
        for fwd in 1...7 {
            let off = movW2Offset + UInt64(fwd * 4)
            let w = try image.readUInt32(at: off)
            if !sawBL {
                if ARM64.branchLinkTarget(instruction: w, at: off) != nil {
                    sawBL = true
                }
                continue
            }
            if uuidPtrReg == nil {
                // ADD Xd, Xbase, #0x108 -> 0x9104_2000 | (baseReg << 5) | rd
                if (w & 0xFFFF_FFC0) == (0x9104_2000 | ((baseReg & 0x1F) << 5)) ||
                   ((w & 0xFFFF_FC00) == 0x9104_2000 && ((w >> 5) & 0x1F) == baseReg)
                {
                    let rd = w & 0x1F
                    if rd < 31 { uuidPtrReg = rd }
                }
            } else if let u = uuidPtrReg {
                // STR Q0, [Xu] -> 0x3D80_0000 | (u << 5)
                if w == (0x3D80_0000 | (u << 5)) {
                    sawUUIDCopy = true
                    break
                }
            }
        }
        guard sawBL && sawUUIDCopy else { return nil }

        guard let start = ARM64.functionStart(
            beforeOrAt: movW2Offset,
            in: image,
            layout: layout,
            limit: 0x1000
        ) else {
            return nil
        }
        let end = ARM64.nextFunctionStart(
            after: start,
            in: image,
            layout: layout,
            limit: 0x1000
        )
        guard start < versionInfo.offset, movW2Offset < end else { return nil }

        return InitAnchor(
            start: start,
            end: end,
            movW2Offset: movW2Offset,
            versionOffset: versionInfo.offset,
            versionReg: versionInfo.reg,
            baseReg: baseReg,
            versionState: versionInfo.state
        )
    }

    private func resolveChSchemaInitEdits(
        anchor: InitAnchor,
        in image: BinaryImage
    ) throws -> [EditSpec] {
        var edits: [EditSpec] = []
        let state = anchor.versionState
        let fnEvidence = "function=ch_schema_init(\(anchor.start.hex)..\(anchor.end.hex))"

        // Header block before `mov w2, #0x100`:
        // 1. `add xOffBase, xBase, #0x160/#0x170`
        edits.append(try uniqueAddSubEdit(
            id: "kernel.hybrid-skywalk-schema.init.csm-off-base",
            in: image,
            range: anchor.start..<anchor.versionOffset,
            isSub: false,
            requireRn: anchor.baseReg,
            cleanImm: 0x160,
            expectedState: state,
            summary: "Shift ch_schema_init csm_off base offset from +0x160 to +0x170",
            evidence: [fnEvidence, "baseReg=x\(anchor.baseReg)"]
        ))

        // 2..6. `str w*, [xBase, #imm]` for tx, rx, alloc, large_alloc, event rings.
        let headerWordStores: [(String, UInt32, String)] = [
            ("tx-rings", 0x118, "Shift ch_schema_init csm_tx_rings store from +0x118 to +0x128"),
            ("rx-rings", 0x11C, "Shift ch_schema_init csm_rx_rings store from +0x11c to +0x12c"),
            ("alloc-rings", 0x120, "Shift ch_schema_init csm_alloc_rings store from +0x120 to +0x130"),
            ("event-rings", 0x124, "Shift ch_schema_init csm_event_rings store from +0x124 to +0x134"),
            ("large-alloc-rings", 0x128, "Shift ch_schema_init csm_large_alloc_rings store from +0x128 to +0x138"),
        ]
        for (suffix, cleanOff, summary) in headerWordStores {
            edits.append(try uniqueLoadStoreUnsignedEdit(
                id: "kernel.hybrid-skywalk-schema.init.\(suffix)",
                in: image,
                range: anchor.start..<anchor.versionOffset,
                isLoad: false,
                is64Bit: false,
                requireRn: anchor.baseReg,
                allowZeroReg: false,
                cleanOffset: cleanOff,
                expectedState: state,
                summary: summary,
                evidence: [fnEvidence, "baseReg=x\(anchor.baseReg)"]
            ))
        }

        // 7. `add x*, xBase, #0x118/#0x128` (pointer to 4x u32 ring counts for `addv.4s`).
        edits.append(try uniqueAddSubEdit(
            id: "kernel.hybrid-skywalk-schema.init.ring-counts-ptr",
            in: image,
            range: anchor.start..<anchor.versionOffset,
            isSub: false,
            requireRn: anchor.baseReg,
            cleanImm: 0x118,
            expectedState: state,
            summary: "Shift ch_schema_init ring-count vector pointer from +0x118 to +0x128",
            evidence: [fnEvidence, "baseReg=x\(anchor.baseReg)"]
        ))

        // 8. `mov wV, #0x12 -> #0x13` (`csm_ver`).
        let origVersionWord = 0x5280_0240 | anchor.versionReg
        let replVersionWord = 0x5280_0260 | anchor.versionReg
        edits.append(EditSpec(
            id: "kernel.hybrid-skywalk-schema.init.csm-ver",
            offset: anchor.versionOffset,
            state: anchor.versionState,
            original: origVersionWord,
            replacement: replVersionWord,
            summary: "Bump Skywalk __user_channel_schema csm_ver from 18 (0x12) to 19 (0x13)",
            evidence: [fnEvidence, "versionReg=w\(anchor.versionReg)", "offset=\(anchor.versionOffset.hex)"]
        ))

        // Body after UUID copy:
        // 9. TX loop `add xLoopPtr, x*, #0x168/#0x178` followed by `stur x*, [xLoopPtr, #-0x8]` nearby.
        let txLoopEdit = try uniqueTxLoopOffsetPtrEdit(
            in: image,
            range: anchor.movW2Offset..<anchor.end,
            expectedState: state,
            evidence: [fnEvidence]
        )
        edits.append(txLoopEdit)

        // Tail bounds check: unique `addv.4s s0, v0` inside `ch_schema_init`.
        let addvOffset = try uniqueInstruction(
            matching: { $0 == Self.addv4sS0V0 },
            in: image,
            range: anchor.movW2Offset..<anchor.end,
            label: "ch_schema_init addv.4s"
        )

        // 10. `ldr w*, [x*, #0x128/#0x138]` within 4 instructions before `addv.4s`.
        let tailLargeStart = addvOffset >= 16 ? addvOffset - 16 : anchor.movW2Offset
        edits.append(try uniqueLoadStoreUnsignedEdit(
            id: "kernel.hybrid-skywalk-schema.init.tail-large-alloc-load",
            in: image,
            range: tailLargeStart..<addvOffset,
            isLoad: true,
            is64Bit: false,
            requireRn: nil,
            allowZeroReg: false,
            cleanOffset: 0x128,
            expectedState: state,
            summary: "Shift ch_schema_init tail bounds csm_large_alloc_rings load from +0x128 to +0x138",
            evidence: [fnEvidence, "addv=\(addvOffset.hex)"]
        ))

        // 11. `sub xR, xR, #0x160/#0x170` within 8 instructions after `addv.4s`.
        let tailSubEnd = min(addvOffset + 32, anchor.end)
        edits.append(try uniqueAddSubEdit(
            id: "kernel.hybrid-skywalk-schema.init.tail-bounds-header-sub",
            in: image,
            range: (addvOffset + 4)..<tailSubEnd,
            isSub: true,
            requireRn: nil,
            cleanImm: 0x160,
            expectedState: state,
            summary: "Shift ch_schema_init tail bounds header size subtract from 0x160 to 0x170",
            evidence: [fnEvidence, "addv=\(addvOffset.hex)"]
        ))

        // 12..21. Discover `schemaPtrReg` from the metadata block preceding `addv.4s`
        //         (specifically the unique `str w*, [xPtr, #0x140/#0x150]` + `str w*, [xPtr, #0x144/#0x154]` pair).
        let schemaPtrReg = try findTailSchemaPointerReg(
            in: image,
            range: anchor.movW2Offset..<addvOffset,
            expectedState: state
        )
        let tailRange = anchor.movW2Offset..<addvOffset
        let tailEvidence = [fnEvidence, "schemaPtrReg=x\(schemaPtrReg)"]

        // Note: `csm_flowadv_offs` (`+0x148`) has two stores (non-NULL and `xzr`),
        // and `csm_stats_offs` (`+0x130`) has two stores (non-NULL and `xzr`).
        edits.append(try uniqueLoadStoreUnsignedEdit(
            id: "kernel.hybrid-skywalk-schema.init.reserved-138",
            in: image,
            range: tailRange,
            isLoad: false,
            is64Bit: true,
            requireRn: schemaPtrReg,
            allowZeroReg: false,
            cleanOffset: 0x138,
            expectedState: state,
            summary: "Shift ch_schema_init +0x138 reserved pointer store to +0x148",
            evidence: tailEvidence
        ))
        edits.append(try uniqueLoadStoreUnsignedEdit(
            id: "kernel.hybrid-skywalk-schema.init.md-type",
            in: image,
            range: tailRange,
            isLoad: false,
            is64Bit: false,
            requireRn: schemaPtrReg,
            allowZeroReg: false,
            cleanOffset: 0x140,
            expectedState: state,
            summary: "Shift ch_schema_init csm_md_type store from +0x140 to +0x150",
            evidence: tailEvidence
        ))
        edits.append(try uniqueLoadStoreUnsignedEdit(
            id: "kernel.hybrid-skywalk-schema.init.md-subtype",
            in: image,
            range: tailRange,
            isLoad: false,
            is64Bit: false,
            requireRn: schemaPtrReg,
            allowZeroReg: false,
            cleanOffset: 0x144,
            expectedState: state,
            summary: "Shift ch_schema_init csm_md_subtype store from +0x144 to +0x154",
            evidence: tailEvidence
        ))
        edits.append(try uniqueLoadStoreUnsignedEdit(
            id: "kernel.hybrid-skywalk-schema.init.flowadv-offs-set",
            in: image,
            range: tailRange,
            isLoad: false,
            is64Bit: true,
            requireRn: schemaPtrReg,
            requireRtNotZero: true,
            allowZeroReg: false,
            cleanOffset: 0x148,
            expectedState: state,
            summary: "Shift ch_schema_init csm_flowadv_offs non-zero store from +0x148 to +0x158",
            evidence: tailEvidence
        ))
        edits.append(try uniqueLoadStoreUnsignedEdit(
            id: "kernel.hybrid-skywalk-schema.init.flowadv-offs-zero",
            in: image,
            range: tailRange,
            isLoad: false,
            is64Bit: true,
            requireRn: schemaPtrReg,
            requireRtZero: true,
            allowZeroReg: true,
            cleanOffset: 0x148,
            expectedState: state,
            summary: "Shift ch_schema_init csm_flowadv_offs zero store from +0x148 to +0x158",
            evidence: tailEvidence
        ))
        edits.append(try uniqueLoadStoreUnsignedEdit(
            id: "kernel.hybrid-skywalk-schema.init.flowadv-max",
            in: image,
            range: tailRange,
            isLoad: false,
            is64Bit: false,
            requireRn: schemaPtrReg,
            allowZeroReg: false,
            cleanOffset: 0x150,
            expectedState: state,
            summary: "Shift ch_schema_init csm_flowadv_max store from +0x150 to +0x160",
            evidence: tailEvidence
        ))
        edits.append(try uniqueLoadStoreUnsignedEdit(
            id: "kernel.hybrid-skywalk-schema.init.stats-offs-set",
            in: image,
            range: tailRange,
            isLoad: false,
            is64Bit: true,
            requireRn: schemaPtrReg,
            requireRtNotZero: true,
            allowZeroReg: false,
            cleanOffset: 0x130,
            expectedState: state,
            summary: "Shift ch_schema_init csm_stats_offs non-zero store from +0x130 to +0x140",
            evidence: tailEvidence
        ))
        edits.append(try uniqueLoadStoreUnsignedEdit(
            id: "kernel.hybrid-skywalk-schema.init.stats-offs-zero",
            in: image,
            range: tailRange,
            isLoad: false,
            is64Bit: true,
            requireRn: schemaPtrReg,
            requireRtZero: true,
            allowZeroReg: true,
            cleanOffset: 0x130,
            expectedState: state,
            summary: "Shift ch_schema_init csm_stats_offs zero store from +0x130 to +0x140",
            evidence: tailEvidence
        ))
        edits.append(try uniqueLoadStoreUnsignedEdit(
            id: "kernel.hybrid-skywalk-schema.init.stats-type",
            in: image,
            range: tailRange,
            isLoad: false,
            is64Bit: false,
            requireRn: schemaPtrReg,
            allowZeroReg: false,
            cleanOffset: 0x12C,
            expectedState: state,
            summary: "Shift ch_schema_init csm_stats_type store from +0x12c to +0x13c",
            evidence: tailEvidence
        ))
        edits.append(try uniqueLoadStoreUnsignedEdit(
            id: "kernel.hybrid-skywalk-schema.init.nexusadv-offs",
            in: image,
            range: tailRange,
            isLoad: false,
            is64Bit: true,
            requireRn: schemaPtrReg,
            allowZeroReg: false,
            cleanOffset: 0x158,
            expectedState: state,
            summary: "Shift ch_schema_init csm_nexusadv_offs store from +0x158 to +0x168",
            evidence: tailEvidence
        ))

        return edits
    }

    private func uniqueTxLoopOffsetPtrEdit(
        in image: BinaryImage,
        range: Range<UInt64>,
        expectedState: SchemaState,
        evidence: [String]
    ) throws -> EditSpec {
        let expectedImm: UInt32 = 0x168 + expectedState.shift
        var matches: [EditSpec] = []
        var cursor = (range.lowerBound + 3) & ~UInt64(3)
        while cursor + 4 <= range.upperBound {
            let w = try image.readUInt32(at: cursor)
            if let decoded = decodeAddSubImmediate(w), !decoded.isSub, decoded.rn < 31, decoded.rd < 31,
               decoded.imm == expectedImm
            {
                let state = expectedState
                // Confirm the loop body executes `stur x*, [xPtr, #-8]` within the next 0x80 bytes.
                let sturExpectedMask: UInt32 = 0xFFFF_F3E0
                let sturExpectedBase: UInt32 = 0xF81F_8000 | (decoded.rd << 5)
                var confirmed = false
                var scan = cursor + 4
                let limit = min(cursor + 0x90, range.upperBound)
                while scan + 4 <= limit {
                    let ws = try image.readUInt32(at: scan)
                    if (ws & sturExpectedMask) == sturExpectedBase {
                        confirmed = true
                        break
                    }
                    scan += 4
                }
                if confirmed {
                    let cleanWord = encodeAddSubImmediate(isSub: false, rd: decoded.rd, rn: decoded.rn, imm: 0x168)
                    let replWord = encodeAddSubImmediate(isSub: false, rd: decoded.rd, rn: decoded.rn, imm: 0x178)
                    matches.append(EditSpec(
                        id: "kernel.hybrid-skywalk-schema.init.tx-csm-off-md",
                        offset: cursor,
                        state: state,
                        original: cleanWord,
                        replacement: replWord,
                        summary: "Shift ch_schema_init TX csm_off[0].csm_md_offs cursor from +0x168 to +0x178",
                        evidence: evidence + ["ptrReg=x\(decoded.rd)", "offset=\(cursor.hex)"]
                    ))
                }
            }
            cursor += 4
        }

        guard !matches.isEmpty else {
            throw PatchfinderError.noCandidate("ch_schema_init TX csm_off cursor")
        }
        guard matches.count == 1, let chosen = matches.first else {
            throw PatchfinderError.ambiguousCandidate(
                "ch_schema_init TX csm_off cursor",
                offsets: matches.map(\.offset)
            )
        }
        return chosen
    }

    private func findTailSchemaPointerReg(
        in image: BinaryImage,
        range: Range<UInt64>,
        expectedState: SchemaState
    ) throws -> UInt32 {
        let expectedFirst = 0x140 + expectedState.shift
        var regs = Set<UInt32>()
        var cursor = (range.lowerBound + 3) & ~UInt64(3)
        while cursor + 12 <= range.upperBound {
            let w0 = try image.readUInt32(at: cursor)
            // `str w*, [xPtr, #0x140/#0x150]` followed within 2 instructions by `str w*, [xPtr, #0x144/#0x154]`.
            if let d0 = decodeLoadStoreUnsigned(w0), !d0.isLoad, !d0.is64Bit, d0.rn < 31,
               d0.byteOffset == expectedFirst
            {
                let expectedNext = d0.byteOffset + 4
                for step in [4, 8] {
                    let w1 = try image.readUInt32(at: cursor + UInt64(step))
                    if let d1 = decodeLoadStoreUnsigned(w1), !d1.isLoad, !d1.is64Bit,
                       d1.rn == d0.rn, d1.byteOffset == expectedNext
                    {
                        regs.insert(d0.rn)
                    }
                }
            }
            cursor += 4
        }
        guard regs.count == 1, let chosen = regs.first else {
            throw regs.isEmpty
                ? PatchfinderError.noCandidate("ch_schema_init tail schema pointer register")
                : PatchfinderError.ambiguousCandidate("ch_schema_init tail schema pointer register", offsets: [])
        }
        return chosen
    }

    // MARK: - 2. Inlined ch_schema_fini bounds checks (exact 2 sites x 3 edits)

    private func resolveChSchemaFiniEdits(
        in image: BinaryImage,
        layout: MachOLayout,
        expectedState: SchemaState
    ) throws -> [EditSpec] {
        struct FiniSite {
            let addvOffset: UInt64
            let baseReg: UInt32
            let csmOffAddOffset: UInt64
            let csmOffAddClean: UInt32
            let csmOffAddRepl: UInt32
            let countsAddOffset: UInt64
            let countsAddClean: UInt32
            let countsAddRepl: UInt32
            let largeLdrOffset: UInt64
            let largeLdrClean: UInt32
            let largeLdrRepl: UInt32
            let state: SchemaState
        }

        var sites: [FiniSite] = []

        for range in layout.executableFileRanges {
            guard range.upperBound >= range.lowerBound + 28 else { continue }
            var cursor = (range.lowerBound + 3) & ~UInt64(3)
            let last = range.upperBound - 4
            while cursor <= last {
                if try image.readUInt32(at: cursor) == Self.addv4sS0V0,
                   let site = try matchFiniSite(atAddv: cursor, in: image)
                {
                    sites.append(site)
                }
                cursor += 4
            }
        }

        guard sites.count == 2 else {
            throw sites.count < 2
                ? PatchfinderError.noCandidate("Skywalk ch_schema_fini bounds checks (expected 2, found \(sites.count))")
                : PatchfinderError.ambiguousCandidate("\(Self.name).ch-schema-fini", offsets: sites.map(\.addvOffset))
        }

        var edits: [EditSpec] = []
        for (idx, site) in sites.enumerated() {
            let n = idx + 1
            let ev = ["site=ch_schema_fini#\(n)", "addv=\(site.addvOffset.hex)", "baseReg=x\(site.baseReg)"]
            edits.append(EditSpec(
                id: "kernel.hybrid-skywalk-schema.fini-\(n).csm-off-base",
                offset: site.csmOffAddOffset,
                state: site.state,
                original: site.csmOffAddClean,
                replacement: site.csmOffAddRepl,
                summary: "Shift ch_schema_fini #\(n) csm_off base from +0x160 to +0x170",
                evidence: ev
            ))
            edits.append(EditSpec(
                id: "kernel.hybrid-skywalk-schema.fini-\(n).ring-counts-ptr",
                offset: site.countsAddOffset,
                state: site.state,
                original: site.countsAddClean,
                replacement: site.countsAddRepl,
                summary: "Shift ch_schema_fini #\(n) ring-count pointer from +0x118 to +0x128",
                evidence: ev
            ))
            edits.append(EditSpec(
                id: "kernel.hybrid-skywalk-schema.fini-\(n).large-alloc-load",
                offset: site.largeLdrOffset,
                state: site.state,
                original: site.largeLdrClean,
                replacement: site.largeLdrRepl,
                summary: "Shift ch_schema_fini #\(n) csm_large_alloc_rings load from +0x128 to +0x138",
                evidence: ev
            ))
        }

        return edits

        func matchFiniSite(atAddv addvOff: UInt64, in image: BinaryImage) throws -> FiniSite? {
            guard addvOff >= 24, addvOff + 16 <= UInt64(image.count) else { return nil }
            // After `addv.4s s0, v0`: `fmov w*, s0`, `add w*, w*, w*`, `add x*, xA, w*, uxtw #4`.
            let fmov = try image.readUInt32(at: addvOff + 4)
            let addW = try image.readUInt32(at: addvOff + 8)
            let addScaled = try image.readUInt32(at: addvOff + 12)
            guard (fmov & 0xFFFF_FFE0) == 0x1E26_0000,
                  (addW & 0xFFE0_FC00) == 0x0B00_0000,
                  (addScaled & 0xFFE0_FC00) == 0x8B20_5000
            else {
                return nil
            }
            let csmOffReg = (addScaled >> 5) & 0x1F

            var csmOffHit: (offset: UInt64, rn: UInt32, state: SchemaState)?
            var countsHit: (offset: UInt64, rn: UInt32, rd: UInt32, state: SchemaState)?
            var largeHit: (offset: UInt64, rn: UInt32, rt: UInt32, state: SchemaState)?
            var sawLdrQ0 = false

            let expectedCsmOff = 0x160 + expectedState.shift
            let expectedCounts = 0x118 + expectedState.shift
            let expectedLarge = 0x128 + expectedState.shift

            let winStart = addvOff - 24
            var scan = winStart
            while scan < addvOff {
                let w = try image.readUInt32(at: scan)
                if let a = decodeAddSubImmediate(w), !a.isSub, a.rn < 31 {
                    if a.rd == csmOffReg && a.imm == expectedCsmOff {
                        csmOffHit = (scan, a.rn, expectedState)
                    } else if a.imm == expectedCounts {
                        countsHit = (scan, a.rn, a.rd, expectedState)
                    }
                } else if let ls = decodeLoadStoreUnsigned(w), ls.isLoad, !ls.is64Bit, ls.rn < 31,
                          ls.byteOffset == expectedLarge
                {
                    largeHit = (scan, ls.rn, ls.rt, expectedState)
                } else if (w & 0xFFFF_FC1F) == 0x3DC0_0000 {
                    sawLdrQ0 = true
                }
                scan += 4
            }

            guard sawLdrQ0,
                  let csmOffHit,
                  let countsHit,
                  let largeHit,
                  csmOffHit.rn == countsHit.rn,
                  csmOffHit.rn == largeHit.rn
            else {
                return nil
            }
            // Reject mixed state inside one site.
            guard csmOffHit.state == countsHit.state && countsHit.state == largeHit.state else {
                throw PatchfinderError.noCandidate(
                    "mixed Skywalk ch_schema_fini state near \(addvOff.hex)"
                )
            }

            let baseReg = csmOffHit.rn
            return FiniSite(
                addvOffset: addvOff,
                baseReg: baseReg,
                csmOffAddOffset: csmOffHit.offset,
                csmOffAddClean: encodeAddSubImmediate(isSub: false, rd: csmOffReg, rn: baseReg, imm: 0x160),
                csmOffAddRepl: encodeAddSubImmediate(isSub: false, rd: csmOffReg, rn: baseReg, imm: 0x170),
                countsAddOffset: countsHit.offset,
                countsAddClean: encodeAddSubImmediate(isSub: false, rd: countsHit.rd, rn: baseReg, imm: 0x118),
                countsAddRepl: encodeAddSubImmediate(isSub: false, rd: countsHit.rd, rn: baseReg, imm: 0x128),
                largeLdrOffset: largeHit.offset,
                largeLdrClean: encodeLoadStoreUnsigned(isLoad: true, is64Bit: false, rt: largeHit.rt, rn: baseReg, byteOffset: 0x128),
                largeLdrRepl: encodeLoadStoreUnsigned(isLoad: true, is64Bit: false, rt: largeHit.rt, rn: baseReg, byteOffset: 0x138),
                state: csmOffHit.state
            )
        }
    }

    // MARK: - 3. Provider Schema Region Sizing (4 sites) + Max-Rings Bound (1 site)

    private func resolveSizingAndMaxRingsEdits(
        in image: BinaryImage,
        layout: MachOLayout,
        expectedState: SchemaState
    ) throws -> [EditSpec] {
        struct SizingSite {
            let lslOffset: UInt64
            let addOffset: UInt64
            let reg: UInt32
            let state: SchemaState
        }
        struct MaxRingsSite {
            let movOffset: UInt64
            let reg: UInt32
            let state: SchemaState
        }

        var sizingSites: [SizingSite] = []
        var maxRingsSites: [MaxRingsSite] = []

        for range in layout.executableFileRanges {
            guard range.upperBound >= range.lowerBound + 48 else { continue }
            var cursor = (range.lowerBound + 3) & ~UInt64(3)
            let last = range.upperBound - 8
            while cursor <= last {
                let w0 = try image.readUInt32(at: cursor)
                if (w0 & Self.lslW4Mask) == Self.lslW4Base {
                    let rd = w0 & 0x1F
                    let w1 = try image.readUInt32(at: cursor + 4)
                    let addClean = encodeAddSubImmediate32(rd: rd, rn: rd, imm: 0x160)
                    let addPatched = encodeAddSubImmediate32(rd: rd, rn: rd, imm: 0x170)
                    if w1 == addClean || w1 == addPatched {
                        // Confirm the paired `0x60`-byte ring descriptor region allocation follows.
                        var sawRingSize96 = false
                        let checkEnd = min(cursor + 44, range.upperBound)
                        var scan = cursor + 8
                        while scan + 4 <= checkEnd {
                            if ((try image.readUInt32(at: scan)) & Self.movW_0x60Mask) == Self.movW_0x60Base {
                                sawRingSize96 = true
                                break
                            }
                            scan += 4
                        }
                        if sawRingSize96 {
                            sizingSites.append(SizingSite(
                                lslOffset: cursor,
                                addOffset: cursor + 4,
                                reg: rd,
                                state: w1 == addClean ? .clean : .patched
                            ))

                            // Check for the `max_rings` overflow guard right before this sizing site.
                            let guardStart = cursor >= 24 ? cursor - 24 : range.lowerBound
                            var g = guardStart
                            while g + 8 <= cursor {
                                let gw0 = try image.readUInt32(at: g)
                                let gw1 = try image.readUInt32(at: g + 4)
                                let greg = gw0 & 0x1F
                                if greg < 31,
                                   gw1 == (Self.movk0xFFFShift16Base | greg)
                                {
                                    if gw0 == ARM64.encodeMOVZ32(destination: greg, immediate: Self.maxRingsCleanImm16) {
                                        maxRingsSites.append(MaxRingsSite(movOffset: g, reg: greg, state: .clean))
                                    } else if gw0 == ARM64.encodeMOVZ32(destination: greg, immediate: Self.maxRingsPatchedImm16) {
                                        maxRingsSites.append(MaxRingsSite(movOffset: g, reg: greg, state: .patched))
                                    }
                                }
                                g += 4
                            }
                        }
                    }
                }
                cursor += 4
            }
        }

        guard sizingSites.count == 4 else {
            throw sizingSites.count < 4
                ? PatchfinderError.noCandidate("Skywalk provider schema sizing sites (expected 4, found \(sizingSites.count))")
                : PatchfinderError.ambiguousCandidate("\(Self.name).schema-sizing", offsets: sizingSites.map(\.addOffset))
        }
        guard maxRingsSites.count == 1, let maxSite = maxRingsSites.first else {
            throw maxRingsSites.isEmpty
                ? PatchfinderError.noCandidate("Skywalk max_rings overflow guard (expected 1)")
                : PatchfinderError.ambiguousCandidate("\(Self.name).max-rings", offsets: maxRingsSites.map(\.movOffset))
        }
        guard maxSite.state == expectedState && sizingSites.allSatisfy({ $0.state == expectedState }) else {
            throw PatchfinderError.noCandidate(
                "mixed Skywalk channel schema state across sizing/max_rings instructions"
            )
        }

        var edits: [EditSpec] = [
            EditSpec(
                id: "kernel.hybrid-skywalk-schema.max-rings-bound",
                offset: maxSite.movOffset,
                state: maxSite.state,
                original: ARM64.encodeMOVZ32(destination: maxSite.reg, immediate: Self.maxRingsCleanImm16)!,
                replacement: ARM64.encodeMOVZ32(destination: maxSite.reg, immediate: Self.maxRingsPatchedImm16)!,
                summary: "Tighten Skywalk max_rings 32-bit overflow bound from 0x0ffffffea to 0x0ffffffe9",
                evidence: ["movOffset=\(maxSite.movOffset.hex)", "reg=w\(maxSite.reg)"]
            ),
        ]

        for (idx, site) in sizingSites.enumerated() {
            let n = idx + 1
            edits.append(EditSpec(
                id: "kernel.hybrid-skywalk-schema.provider-sizing-\(n)",
                offset: site.addOffset,
                state: site.state,
                original: encodeAddSubImmediate32(rd: site.reg, rn: site.reg, imm: 0x160),
                replacement: encodeAddSubImmediate32(rd: site.reg, rn: site.reg, imm: 0x170),
                summary: "Grow provider schema region sizing #\(n) header constant from 0x160 to 0x170",
                evidence: ["lslOffset=\(site.lslOffset.hex)", "addOffset=\(site.addOffset.hex)", "reg=w\(site.reg)"]
            ))
        }
        return edits
    }

    // MARK: - Instruction Decoding / Encoding Helpers

    private struct DecodedAddSub {
        let isSub: Bool
        let rd: UInt32
        let rn: UInt32
        let imm: UInt32
    }

    private struct DecodedLoadStore {
        let isLoad: Bool
        let is64Bit: Bool
        let rt: UInt32
        let rn: UInt32
        let byteOffset: UInt32
    }

    private func decodeAddSubImmediate(_ w: UInt32) -> DecodedAddSub? {
        // 64-bit unshifted ADD/SUB (immediate): sf=1, op=0/1, S=0, 100010, sh=0
        let op = w & 0xFFC0_0000
        guard op == 0x9100_0000 || op == 0xD100_0000 else { return nil }
        return DecodedAddSub(
            isSub: op == 0xD100_0000,
            rd: w & 0x1F,
            rn: (w >> 5) & 0x1F,
            imm: (w >> 10) & 0xFFF
        )
    }

    private func encodeAddSubImmediate(isSub: Bool, rd: UInt32, rn: UInt32, imm: UInt32) -> UInt32 {
        precondition(rd < 32 && rn < 32 && imm < 0x1000)
        let base: UInt32 = isSub ? 0xD100_0000 : 0x9100_0000
        return base | (imm << 10) | (rn << 5) | rd
    }

    private func encodeAddSubImmediate32(rd: UInt32, rn: UInt32, imm: UInt32) -> UInt32 {
        precondition(rd < 32 && rn < 32 && imm < 0x1000)
        // 32-bit unshifted ADD (immediate): 0x1100_0000
        return 0x1100_0000 | (imm << 10) | (rn << 5) | rd
    }

    private func decodeLoadStoreUnsigned(_ w: UInt32) -> DecodedLoadStore? {
        let op = w & 0xFFC0_0000
        let imm12 = (w >> 10) & 0xFFF
        let rn = (w >> 5) & 0x1F
        let rt = w & 0x1F
        switch op {
        case 0xB900_0000: return DecodedLoadStore(isLoad: false, is64Bit: false, rt: rt, rn: rn, byteOffset: imm12 * 4)
        case 0xB940_0000: return DecodedLoadStore(isLoad: true, is64Bit: false, rt: rt, rn: rn, byteOffset: imm12 * 4)
        case 0xF900_0000: return DecodedLoadStore(isLoad: false, is64Bit: true, rt: rt, rn: rn, byteOffset: imm12 * 8)
        case 0xF940_0000: return DecodedLoadStore(isLoad: true, is64Bit: true, rt: rt, rn: rn, byteOffset: imm12 * 8)
        default: return nil
        }
    }

    private func encodeLoadStoreUnsigned(
        isLoad: Bool,
        is64Bit: Bool,
        rt: UInt32,
        rn: UInt32,
        byteOffset: UInt32
    ) -> UInt32 {
        let scale: UInt32 = is64Bit ? 8 : 4
        precondition(rt < 32 && rn < 32 && byteOffset % scale == 0 && byteOffset / scale < 0x1000)
        let base: UInt32 = switch (is64Bit, isLoad) {
        case (false, false): 0xB900_0000
        case (false, true):  0xB940_0000
        case (true, false):  0xF900_0000
        case (true, true):   0xF940_0000
        }
        return base | ((byteOffset / scale) << 10) | (rn << 5) | rt
    }

    private func uniqueInstruction(
        matching predicate: (UInt32) -> Bool,
        in image: BinaryImage,
        range: Range<UInt64>,
        label: String
    ) throws -> UInt64 {
        var hits: [UInt64] = []
        var cursor = (range.lowerBound + 3) & ~UInt64(3)
        while cursor + 4 <= range.upperBound {
            if predicate(try image.readUInt32(at: cursor)) {
                hits.append(cursor)
            }
            cursor += 4
        }
        guard !hits.isEmpty else {
            throw PatchfinderError.noCandidate(label)
        }
        guard hits.count == 1, let chosen = hits.first else {
            throw PatchfinderError.ambiguousCandidate(label, offsets: hits)
        }
        return chosen
    }

    private func uniqueAddSubEdit(
        id: String,
        in image: BinaryImage,
        range: Range<UInt64>,
        isSub: Bool,
        requireRn: UInt32?,
        cleanImm: UInt32,
        expectedState: SchemaState,
        summary: String,
        evidence: [String]
    ) throws -> EditSpec {
        let patchedImm = cleanImm + 0x10
        let expectedImm = cleanImm + expectedState.shift
        var matches: [EditSpec] = []
        var cursor = (range.lowerBound + 3) & ~UInt64(3)
        while cursor + 4 <= range.upperBound {
            let w = try image.readUInt32(at: cursor)
            if let d = decodeAddSubImmediate(w), d.isSub == isSub,
               d.imm == expectedImm,
               requireRn == nil || d.rn == requireRn,
               d.rn < 31, d.rd < 31
            {
                matches.append(EditSpec(
                    id: id,
                    offset: cursor,
                    state: expectedState,
                    original: encodeAddSubImmediate(isSub: isSub, rd: d.rd, rn: d.rn, imm: cleanImm),
                    replacement: encodeAddSubImmediate(isSub: isSub, rd: d.rd, rn: d.rn, imm: patchedImm),
                    summary: summary,
                    evidence: evidence + ["offset=\(cursor.hex)"]
                ))
            }
            cursor += 4
        }
        guard !matches.isEmpty else {
            throw PatchfinderError.noCandidate(id)
        }
        guard matches.count == 1, let chosen = matches.first else {
            throw PatchfinderError.ambiguousCandidate(id, offsets: matches.map(\.offset))
        }
        return chosen
    }

    private func uniqueLoadStoreUnsignedEdit(
        id: String,
        in image: BinaryImage,
        range: Range<UInt64>,
        isLoad: Bool,
        is64Bit: Bool,
        requireRn: UInt32?,
        requireRtZero: Bool = false,
        requireRtNotZero: Bool = false,
        allowZeroReg: Bool,
        cleanOffset: UInt32,
        expectedState: SchemaState,
        summary: String,
        evidence: [String]
    ) throws -> EditSpec {
        let patchedOffset = cleanOffset + 0x10
        let expectedOffset = cleanOffset + expectedState.shift
        var matches: [EditSpec] = []
        var cursor = (range.lowerBound + 3) & ~UInt64(3)
        while cursor + 4 <= range.upperBound {
            let w = try image.readUInt32(at: cursor)
            if let d = decodeLoadStoreUnsigned(w),
               d.isLoad == isLoad,
               d.is64Bit == is64Bit,
               d.byteOffset == expectedOffset,
               requireRn == nil || d.rn == requireRn,
               d.rn < 31,
               allowZeroReg || d.rt < 31,
               !requireRtZero || d.rt == 31,
               !requireRtNotZero || d.rt < 31
            {
                matches.append(EditSpec(
                    id: id,
                    offset: cursor,
                    state: expectedState,
                    original: encodeLoadStoreUnsigned(
                        isLoad: isLoad, is64Bit: is64Bit, rt: d.rt, rn: d.rn, byteOffset: cleanOffset
                    ),
                    replacement: encodeLoadStoreUnsigned(
                        isLoad: isLoad, is64Bit: is64Bit, rt: d.rt, rn: d.rn, byteOffset: patchedOffset
                    ),
                    summary: summary,
                    evidence: evidence + ["offset=\(cursor.hex)"]
                ))
            }
            cursor += 4
        }
        guard !matches.isEmpty else {
            throw PatchfinderError.noCandidate(id)
        }
        guard matches.count == 1, let chosen = matches.first else {
            throw PatchfinderError.ambiguousCandidate(id, offsets: matches.map(\.offset))
        }
        return chosen
    }
}
