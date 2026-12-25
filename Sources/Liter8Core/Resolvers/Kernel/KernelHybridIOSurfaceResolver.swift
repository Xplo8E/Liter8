import Foundation

/// Semantically bridges iOS 27 (`24B156`) `IOSurfaceRootUserClient` bulk-attachment
/// selectors `27` (`set_bulk_attachments`) and `28` (`get_bulk_attachments`) from the
/// `0xa0`-byte userland struct layout to the `0x90`-byte `22H390` kernel layout.
///
/// ## Verified `22H390` vs `24B156` ABI Delta
/// Exhaustive diff of all 57 shared `IOExternalMethodDispatch2022` entries (`0..56`,
/// stride `40` bytes) in `com.apple.iokit.IOSurface.__DATA_CONST`:
/// - Only `sel[27]` (`set_bulk_attachments`) and `sel[28]` (`get_bulk_attachments`)
///   changed structure sizes (`0x90` -> `0xa0`).
/// - All 18 `22H390` bulk-attachment dirty-mask bits (`0..17`, `0x3ffff`) map to
///   identical wire offsets (`[0x00..0x65]` and `[0x68..0x73]`). Bits `18..21`
///   (`0x66`, `0x74..0x7f`, `0x80..0x81`, `0x82..0x83`) are new in `24B156`.
/// - `24B156` `IOSurfaceSetBulkAttachments` (`sel[27]`, `bi = 0xa0`):
///   - `[0x00..0x83]`: attachment bytes (`0x84` B)
///   - `[0x88..0x8f]`: caller byte length (`<= 0x84`, unused by `24B156` kernel)
///   - `[0x90..0x97]`: `dirtyMask` (`uint64_t`, bits `0..21`)
///   - `[0x98..0x9b]`: `surfaceID` (`uint32_t`)
/// - `22H390` `sel[27]` (`bi = 0x90`):
///   - `[0x00..0x73]`: attachment bytes (`0x74` B)
///   - `[0x80..0x87]`: `dirtyMask` (`uint64_t`, bits `0..17`)
///   - `[0x88..0x8b]`: `surfaceID` (`uint32_t`)
/// - `sel[27]` restricted entry (`57 + 27 = 84`) shares the same handler pointer
///   as primary `sel[27]` and must also accept `bi = 0xa0`.
/// - `sel[28]` restricted entry (`57 + 28 = 85`) points to the `kIOReturnNotPermitted`
///   (`0xe00002e2`) stub and MUST remain untouched so restricted access is never widened.
/// - `sel[31]` is unchanged (`si=3, bi=0, so=0, bo=0`).
/// - New `24B156` selectors `57..59` are the `IOSurfaceTransaction` API
///   (`AppendTransaction`, `QueryTransactionList`, `PruneTransactionList`).
///   Only `sel[58]` is called in `24B156` `IOSurface.framework`, and it returns
///   nonzero errors cleanly without crashing.
///
/// ## Cave Allocation
/// Places an 80-word (`320`-byte) shim (33 words for `sel[27]` + 47 words for `sel[28]`)
/// in a verified zero-filled padding cave inside `com.apple.kernel.__TEXT_EXEC` with
/// `headSlackWords = 2048` and `tailReserveWords = 1024`, keeping it strictly disjoint
/// from `KernelHybridSysctlResolver` (`64`), `KernelHybridIOMFBResolver` (`256`),
/// `KernelHybridHIDEventResolver` (`512`), `KernelHybridIOGPUResolver` (`1024`),
/// `KernelHybridPrivGrantResolver` (`1536`), and tail-allocated caves.
public struct KernelHybridIOSurfaceResolver: Sendable {
    public static let name = "kernel-hybrid-iosurface"

    private static let ioSurfaceKextName = "com.apple.iokit.IOSurface"
    private static let dispatchEntryStride: UInt64 = 40
    private static let primaryEntryCount = 57
    private static let totalEntryCount = primaryEntryCount * 2
    private static let selSetBulk = 27
    private static let selGetBulk = 28
    private static let selCheck31 = 31

    private static let structSizeIOS18: UInt32 = 0x90
    private static let structSizeIOS27: UInt32 = 0xA0

    private static let setBulkShimWordCount: UInt64 = 33
    private static let getBulkShimWordCount: UInt64 = 47
    private static let totalShimWordCount: UInt64 = setBulkShimWordCount + getBulkShimWordCount // 80 words = 320B
    private static let headSlackWords: UInt64 = 2048
    private static let tailReserveWords: UInt64 = 1024

    // Expected stock instruction words in 22H390 IOSurface stubs and denied stub.
    private static let btiC: UInt32 = 0xD503_245F
    private static let pacibsp: UInt32 = 0xD503_237F
    private static let sel27LdrInput: UInt32 = 0xF940_1841      // ldr x1, [x2, #0x30]
    private static let sel27InnerLdrID: UInt32 = 0xB940_8821    // ldr w1, [x1, #0x88]
    private static let sel28LdrScalar: UInt32 = 0xF940_1048     // ldr x8, [x2, #0x20]
    private static let sel28LdrID: UInt32 = 0xB940_0101         // ldr w1, [x8]
    private static let sel28LdrOut: UInt32 = 0xF940_2C48        // ldr x8, [x2, #0x58]
    private static let sel28AddOutSize: UInt32 = 0x9101_8043    // add x3, x2, #0x60
    private static let sel28MovOut: UInt32 = 0xAA08_03E2        // mov x2, x8
    private static let sel28InnerMov90: UInt32 = 0x5280_1208    // mov w8, #0x90
    private static let sel28InnerStrSize: UInt32 = 0xB900_0288  // str w8, [x20]
    private static let deniedMovNotPerm: UInt32 = 0x5280_5C40   // mov w0, #0x2e2
    private static let deniedMovkE000: UInt32 = 0x72BC_0000     // movk w0, #0xe000, lsl #16
    private static let retWord: UInt32 = 0xD65F_03C0            // ret

    public init() {}

    public func resolve(in image: BinaryImage) throws -> [PatchRecord] {
        let layout = try MachOLayout(image: image)
        let segments = try resolveSegments(in: image, layout: layout)
        let site = try locateBulkAttachmentSite(in: image, layout: layout, segments: segments)

        let cave: UInt64
        if let existingCave = site.existingCave {
            cave = existingCave
            let expectedShim = try buildCombinedShim(site: site, cave: cave, layout: layout)
            for (index, expectedWord) in expectedShim.enumerated() {
                let actual = try image.readUInt32(at: cave + UInt64(index * 4))
                guard actual == expectedWord else {
                    throw PatchfinderError.noCandidate(
                        "IOSurface hybrid bulk-attachment already-applied shim mismatch at word \(index)"
                    )
                }
            }
        } else {
            cave = try resolvePaddingCave(site: site, in: image, layout: layout, kernelExecRanges: segments.kernelExec)
        }

        let getBulkCave = cave + Self.setBulkShimWordCount * 4
        let shimWords = try buildCombinedShim(site: site, cave: cave, layout: layout)
        let branchSetBulk = try Self.encodeBranch(
            from: site.sel27BranchOffset,
            to: cave,
            link: false,
            layout: layout,
            description: "IOSurface sel[27] branch to hybrid 0xa0->0x90 shim"
        )
        let branchGetBulk = try Self.encodeBranch(
            from: site.sel28BranchOffset,
            to: getBulkCave,
            link: false,
            layout: layout,
            description: "IOSurface sel[28] branch to hybrid 0x90->0xa0 shim"
        )

        var records: [PatchRecord] = []
        records.reserveCapacity(Int(Self.totalShimWordCount) + 5)

        // Dispatch size checks (plain UInt32 fields in IOExternalMethodDispatch2022; no PAC bits).
        records.append(PatchRecord(
            id: "kernel.hybrid-iosurface.sel27-dispatch-input-size",
            component: "kernelcache",
            offset: site.dispatchTableOffset + UInt64(Self.selSetBulk) * Self.dispatchEntryStride + 12,
            original: Self.structSizeIOS18,
            replacement: Self.structSizeIOS27,
            summary: "Accept iOS 27 0xa0-byte input struct in IOSurfaceRootUserClient sel[27] (set_bulk_attachments)",
            evidence: [
                "IOSurface dispatch table @ \(site.dispatchTableOffset.hex), entry[27] -> \(site.sel27Offset.hex)",
                "checkStructureInputSize: \(Self.structSizeIOS18.hex) -> \(Self.structSizeIOS27.hex)",
            ]
        ))
        records.append(PatchRecord(
            id: "kernel.hybrid-iosurface.sel27-restricted-input-size",
            component: "kernelcache",
            offset: site.dispatchTableOffset + UInt64(Self.primaryEntryCount + Self.selSetBulk) * Self.dispatchEntryStride + 12,
            original: Self.structSizeIOS18,
            replacement: Self.structSizeIOS27,
            summary: "Accept iOS 27 0xa0-byte input struct in restricted IOSurfaceRootUserClient sel[84] (shared sel[27] handler)",
            evidence: [
                "IOSurface restricted entry[84] shares handler @ \(site.sel27Offset.hex)",
                "checkStructureInputSize: \(Self.structSizeIOS18.hex) -> \(Self.structSizeIOS27.hex)",
            ]
        ))
        records.append(PatchRecord(
            id: "kernel.hybrid-iosurface.sel28-dispatch-output-size",
            component: "kernelcache",
            offset: site.dispatchTableOffset + UInt64(Self.selGetBulk) * Self.dispatchEntryStride + 20,
            original: Self.structSizeIOS18,
            replacement: Self.structSizeIOS27,
            summary: "Accept iOS 27 0xa0-byte output struct in IOSurfaceRootUserClient sel[28] (get_bulk_attachments)",
            evidence: [
                "IOSurface dispatch table @ \(site.dispatchTableOffset.hex), entry[28] -> \(site.sel28Offset.hex)",
                "restricted entry[85] remains denied stub (kIOReturnNotPermitted)",
                "checkStructureOutputSize: \(Self.structSizeIOS18.hex) -> \(Self.structSizeIOS27.hex)",
            ]
        ))

        for (index, word) in shimWords.enumerated() {
            let role = index < Int(Self.setBulkShimWordCount) ? "set-bulk" : "get-bulk"
            records.append(PatchRecord(
                id: "kernel.hybrid-iosurface.shim.\(index)",
                component: "kernelcache",
                offset: cave + UInt64(index * 4),
                original: 0,
                replacement: word,
                summary: "Bridge iOS 27 IOSurface \(role) bulk-attachment layout (0xa0 <-> 0x90)",
                evidence: [
                    "com.apple.kernel __TEXT_EXEC cave @ \(cave.hex)",
                    "shim word \(index)/\(Self.totalShimWordCount)",
                ]
            ))
        }

        records.append(PatchRecord(
            id: "kernel.hybrid-iosurface.sel27-entry",
            component: "kernelcache",
            offset: site.sel27BranchOffset,
            original: Self.sel27LdrInput,
            replacement: branchSetBulk,
            summary: "Redirect IOSurface sel[27] stub (+4, preserving BTI C) to 0xa0->0x90 translator shim",
            evidence: [
                "sel[27] @ \(site.sel27Offset.hex) -> inner @ \(site.inner27Offset.hex)",
                "branch @ \(site.sel27BranchOffset.hex) -> cave @ \(cave.hex)",
            ]
        ))
        records.append(PatchRecord(
            id: "kernel.hybrid-iosurface.sel28-entry",
            component: "kernelcache",
            offset: site.sel28BranchOffset,
            original: Self.sel28LdrScalar,
            replacement: branchGetBulk,
            summary: "Redirect IOSurface sel[28] stub (+4, preserving BTI C) to 0x90->0xa0 translator shim",
            evidence: [
                "sel[28] @ \(site.sel28Offset.hex) -> inner @ \(site.inner28Offset.hex)",
                "branch @ \(site.sel28BranchOffset.hex) -> cave @ \(getBulkCave.hex)",
            ]
        ))

        return records
    }

    // MARK: - Segment Discovery

    private struct ResolvedSegments {
        let ioSurfaceDataConst: [Range<UInt64>]
        let ioSurfaceTextExec: [Range<UInt64>]
        let kernelExec: [Range<UInt64>]
    }

    private func resolveSegments(in image: BinaryImage, layout: MachOLayout) throws -> ResolvedSegments {
        let commandCount = try image.readUInt32(at: 16)
        var commandOffset: UInt64 = 32
        var ioSurfaceHeader: UInt64?
        var kernelHeader: UInt64?

        for _ in 0..<commandCount {
            let cmd = try image.readUInt32(at: commandOffset)
            let cmdSize = UInt64(try image.readUInt32(at: commandOffset + 4))
            guard cmdSize >= 8 else { break }
            if cmd == 0x8000_0035 { // LC_FILESET_ENTRY
                let fileOffset = try image.readUInt64(at: commandOffset + 16)
                let nameOffset = UInt64(try image.readUInt32(at: commandOffset + 24))
                if nameOffset < cmdSize {
                    let raw = try image.bytes(at: commandOffset + nameOffset, count: Int(cmdSize - nameOffset))
                    let entryName = String(decoding: raw.prefix { $0 != 0 }, as: UTF8.self)
                    if entryName == Self.ioSurfaceKextName {
                        ioSurfaceHeader = fileOffset
                    } else if entryName == "com.apple.kernel" {
                        kernelHeader = fileOffset
                    }
                }
            }
            commandOffset += cmdSize
        }

        let ioDataConst: [Range<UInt64>]
        let ioTextExec: [Range<UInt64>]
        if let header = ioSurfaceHeader {
            ioDataConst = try segmentFileRanges(named: "__DATA_CONST", inMachOAt: header, image: image)
            ioTextExec = try segmentFileRanges(named: "__TEXT_EXEC", inMachOAt: header, image: image)
            guard !ioDataConst.isEmpty, !ioTextExec.isEmpty else {
                throw PatchfinderError.missingAnchor("\(Self.ioSurfaceKextName) __DATA_CONST/__TEXT_EXEC")
            }
        } else {
            // Standalone / synthetic Mach-O test image fallback (no LC_FILESET_ENTRY).
            ioDataConst = try segmentFileRanges(named: "__DATA_CONST", inMachOAt: 0, image: image)
            ioTextExec = layout.executableFileRanges
            guard !ioDataConst.isEmpty, !ioTextExec.isEmpty else {
                throw PatchfinderError.missingAnchor("__DATA_CONST/__TEXT_EXEC")
            }
        }

        let kernelExec: [Range<UInt64>]
        if let header = kernelHeader {
            let found = try segmentFileRanges(named: "__TEXT_EXEC", inMachOAt: header, image: image)
            kernelExec = found.isEmpty ? layout.executableFileRanges : found
        } else {
            kernelExec = layout.executableFileRanges
        }

        return ResolvedSegments(
            ioSurfaceDataConst: ioDataConst,
            ioSurfaceTextExec: ioTextExec,
            kernelExec: kernelExec
        )
    }

    private func segmentFileRanges(
        named targetName: String,
        inMachOAt headerOffset: UInt64,
        image: BinaryImage
    ) throws -> [Range<UInt64>] {
        guard headerOffset + 32 <= image.count,
              try image.readUInt32(at: headerOffset) == 0xFEED_FACF
        else {
            return []
        }
        let commandCount = try image.readUInt32(at: headerOffset + 16)
        var cursor = headerOffset + 32
        var ranges: [Range<UInt64>] = []
        for _ in 0..<commandCount {
            guard cursor + 8 <= image.count else { break }
            let cmd = try image.readUInt32(at: cursor)
            let cmdSize = UInt64(try image.readUInt32(at: cursor + 4))
            guard cmdSize >= 8, cursor + cmdSize <= image.count else { break }
            if cmd == 0x19, cmdSize >= 72 { // LC_SEGMENT_64
                let rawName = try image.bytes(at: cursor + 8, count: 16)
                let segName = String(decoding: rawName.prefix { $0 != 0 }, as: UTF8.self)
                let fileOff = try image.readUInt64(at: cursor + 40)
                let fileSize = try image.readUInt64(at: cursor + 48)
                if segName == targetName, fileSize > 0, fileOff + fileSize <= image.count {
                    ranges.append(fileOff..<(fileOff + fileSize))
                }
            }
            cursor += cmdSize
        }
        return ranges
    }

    // MARK: - Semantic Site Discovery

    private struct BulkAttachmentSite {
        let dispatchTableOffset: UInt64
        let sel27Offset: UInt64
        let sel27BranchOffset: UInt64
        let inner27Offset: UInt64
        let sel28Offset: UInt64
        let sel28BranchOffset: UInt64
        let inner28Offset: UInt64
        let existingCave: UInt64?
    }

    private func locateBulkAttachmentSite(
        in image: BinaryImage,
        layout: MachOLayout,
        segments: ResolvedSegments
    ) throws -> BulkAttachmentSite {
        let tableBytes = UInt64(Self.totalEntryCount) * Self.dispatchEntryStride
        var matches: [BulkAttachmentSite] = []

        for range in segments.ioSurfaceDataConst {
            guard range.upperBound - range.lowerBound >= tableBytes else { continue }
            var tableOffset = (range.lowerBound + 7) & ~UInt64(7)
            let maxStart = range.upperBound - tableBytes
            while tableOffset <= maxStart {
                if let site = try verifyDispatchTable(
                    at: tableOffset,
                    in: image,
                    layout: layout,
                    segments: segments
                ) {
                    matches.append(site)
                }
                tableOffset += 8
            }
        }

        guard matches.count == 1, let only = matches.first else {
            if matches.isEmpty {
                throw PatchfinderError.noCandidate("IOSurfaceRootUserClient bulk-attachment dispatch table")
            }
            throw PatchfinderError.ambiguousCandidate(
                "IOSurfaceRootUserClient bulk-attachment dispatch table",
                offsets: matches.map(\.dispatchTableOffset)
            )
        }
        return only
    }

    private func verifyDispatchTable(
        at tableOffset: UInt64,
        in image: BinaryImage,
        layout: MachOLayout,
        segments: ResolvedSegments
    ) throws -> BulkAttachmentSite? {
        func entryOffset(_ index: Int) -> UInt64 {
            tableOffset + UInt64(index) * Self.dispatchEntryStride
        }

        // Fast signature filter on sel[27], sel[28], sel[31], restr[27], restr[28].
        let e27 = entryOffset(Self.selSetBulk)
        let e28 = entryOffset(Self.selGetBulk)
        let e31 = entryOffset(Self.selCheck31)
        let r27 = entryOffset(Self.primaryEntryCount + Self.selSetBulk)
        let r28 = entryOffset(Self.primaryEntryCount + Self.selGetBulk)

        let si27 = try image.readUInt32(at: e27 + 8)
        let bi27 = try image.readUInt32(at: e27 + 12)
        let so27 = try image.readUInt32(at: e27 + 16)
        let bo27 = try image.readUInt32(at: e27 + 20)
        guard si27 == 0, so27 == 0, bo27 == 0,
              (bi27 == Self.structSizeIOS18 || bi27 == Self.structSizeIOS27)
        else { return nil }

        let si28 = try image.readUInt32(at: e28 + 8)
        let bi28 = try image.readUInt32(at: e28 + 12)
        let so28 = try image.readUInt32(at: e28 + 16)
        let bo28 = try image.readUInt32(at: e28 + 20)
        guard si28 == 1, bi28 == 0, so28 == 0,
              (bo28 == Self.structSizeIOS18 || bo28 == Self.structSizeIOS27)
        else { return nil }

        let si31 = try image.readUInt32(at: e31 + 8)
        let bi31 = try image.readUInt32(at: e31 + 12)
        let so31 = try image.readUInt32(at: e31 + 16)
        let bo31 = try image.readUInt32(at: e31 + 20)
        guard si31 == 3, bi31 == 0, so31 == 0, bo31 == 0 else { return nil }

        let rsi27 = try image.readUInt32(at: r27 + 8)
        let rbi27 = try image.readUInt32(at: r27 + 12)
        let rso27 = try image.readUInt32(at: r27 + 16)
        let rbo27 = try image.readUInt32(at: r27 + 20)
        guard rsi27 == 0, rso27 == 0, rbo27 == 0, rbi27 == bi27 else { return nil }

        let rsi28 = try image.readUInt32(at: r28 + 8)
        let rbi28 = try image.readUInt32(at: r28 + 12)
        let rso28 = try image.readUInt32(at: r28 + 16)
        let rbo28 = try image.readUInt32(at: r28 + 20)
        guard rsi28 == 1, rbi28 == 0, rso28 == 0, rbo28 == Self.structSizeIOS18 else { return nil }

        let fn27Raw = try image.readUInt64(at: e27)
        let fnR27Raw = try image.readUInt64(at: r27)
        let fn28Raw = try image.readUInt64(at: e28)
        let fnR28Raw = try image.readUInt64(at: r28)
        let fn31Raw = try image.readUInt64(at: e31)

        guard let sel27Off = decodeHandlerOffset(fn27Raw, in: segments.ioSurfaceTextExec, image: image, layout: layout),
              let selR27Off = decodeHandlerOffset(fnR27Raw, in: segments.ioSurfaceTextExec, image: image, layout: layout),
              sel27Off == selR27Off,
              let sel28Off = decodeHandlerOffset(fn28Raw, in: segments.ioSurfaceTextExec, image: image, layout: layout),
              let deniedOff = decodeHandlerOffset(fnR28Raw, in: segments.ioSurfaceTextExec, image: image, layout: layout),
              deniedOff != sel28Off,
              decodeHandlerOffset(fn31Raw, in: segments.ioSurfaceTextExec, image: image, layout: layout) != nil
        else { return nil }

        // Verify restricted sel[28] points to kIOReturnNotPermitted stub (bti c; mov w0, #0x2e2; movk w0, #0xe000, lsl #16; ret).
        guard deniedOff + 16 <= image.count,
              try image.readUInt32(at: deniedOff) == Self.btiC,
              try image.readUInt32(at: deniedOff + 4) == Self.deniedMovNotPerm,
              try image.readUInt32(at: deniedOff + 8) == Self.deniedMovkE000,
              try image.readUInt32(at: deniedOff + 12) == Self.retWord
        else { return nil }

        // Verify sel[27] stub shape: bti c; (ldr x1, [x2, #0x30] | b cave); b inner27
        guard sel27Off + 12 <= image.count,
              try image.readUInt32(at: sel27Off) == Self.btiC,
              let inner27Off = Self.decodeUnconditionalBranchTarget(
                  word: try image.readUInt32(at: sel27Off + 8),
                  at: sel27Off + 8,
                  layout: layout
              ),
              segments.ioSurfaceTextExec.contains(where: { $0.contains(inner27Off) }),
              try verifyInner27(at: inner27Off, in: image)
        else { return nil }

        // Verify sel[28] stub shape: bti c; (ldr x8, [x2, #0x20] | b cave_get); ldr w1, [x8]; ldr x8, [x2, #0x58]; add x3, x2, #0x60; mov x2, x8; b inner28
        guard sel28Off + 28 <= image.count,
              try image.readUInt32(at: sel28Off) == Self.btiC,
              try image.readUInt32(at: sel28Off + 8) == Self.sel28LdrID,
              try image.readUInt32(at: sel28Off + 12) == Self.sel28LdrOut,
              try image.readUInt32(at: sel28Off + 16) == Self.sel28AddOutSize,
              try image.readUInt32(at: sel28Off + 20) == Self.sel28MovOut,
              let inner28Off = Self.decodeUnconditionalBranchTarget(
                  word: try image.readUInt32(at: sel28Off + 24),
                  at: sel28Off + 24,
                  layout: layout
              ),
              segments.ioSurfaceTextExec.contains(where: { $0.contains(inner28Off) }),
              try verifyInner28(at: inner28Off, in: image)
        else { return nil }

        // Require all-stock or all-patched state (fail closed on partial/mixed state).
        let w27 = try image.readUInt32(at: sel27Off + 4)
        let w28 = try image.readUInt32(at: sel28Off + 4)
        let existingCave: UInt64?
        if w27 == Self.sel27LdrInput && w28 == Self.sel28LdrScalar {
            guard bi27 == Self.structSizeIOS18, bo28 == Self.structSizeIOS18 else {
                throw PatchfinderError.noCandidate(
                    "IOSurface bulk-attachment dispatch size already modified while stubs remain stock"
                )
            }
            existingCave = nil
        } else if let cave27 = Self.decodeUnconditionalBranchTarget(word: w27, at: sel27Off + 4, layout: layout),
                  let cave28 = Self.decodeUnconditionalBranchTarget(word: w28, at: sel28Off + 4, layout: layout) {
            guard bi27 == Self.structSizeIOS27,
                  bo28 == Self.structSizeIOS27,
                  cave28 == cave27 + Self.setBulkShimWordCount * 4,
                  segments.kernelExec.contains(where: { $0.lowerBound <= cave27 && cave27 + Self.totalShimWordCount * 4 <= $0.upperBound })
            else {
                throw PatchfinderError.noCandidate(
                    "IOSurface bulk-attachment partial or inconsistent already-applied patch state"
                )
            }
            existingCave = cave27
        } else {
            throw PatchfinderError.noCandidate(
                "IOSurface bulk-attachment stub instructions are neither stock nor valid patched branches"
            )
        }

        return BulkAttachmentSite(
            dispatchTableOffset: tableOffset,
            sel27Offset: sel27Off,
            sel27BranchOffset: sel27Off + 4,
            inner27Offset: inner27Off,
            sel28Offset: sel28Off,
            sel28BranchOffset: sel28Off + 4,
            inner28Offset: inner28Off,
            existingCave: existingCave
        )
    }

    private func verifyInner27(at offset: UInt64, in image: BinaryImage) throws -> Bool {
        guard offset + 0x20 <= image.count,
              try image.readUInt32(at: offset) == Self.pacibsp
        else { return false }
        var cursor = offset + 4
        let limit = offset + 0x20
        while cursor + 4 <= limit {
            if try image.readUInt32(at: cursor) == Self.sel27InnerLdrID {
                return true
            }
            cursor += 4
        }
        return false
    }

    private func verifyInner28(at offset: UInt64, in image: BinaryImage) throws -> Bool {
        guard offset + 0x80 <= image.count,
              try image.readUInt32(at: offset) == Self.pacibsp
        else { return false }
        var sawMov90At: UInt64?
        var cursor = offset + 4
        let limit = offset + 0x80
        while cursor + 4 <= limit {
            let word = try image.readUInt32(at: cursor)
            if word == Self.sel28InnerMov90 {
                sawMov90At = cursor
            } else if word == Self.sel28InnerStrSize, let movAt = sawMov90At, cursor - movAt <= 12 {
                return true
            }
            cursor += 4
        }
        return false
    }

    private func decodeHandlerOffset(
        _ rawFn: UInt64,
        in execRanges: [Range<UInt64>],
        image: BinaryImage,
        layout: MachOLayout
    ) -> UInt64? {
        guard rawFn != 0 else { return nil }
        let imageSize = UInt64(image.count)
        if (rawFn & (1 << 63)) != 0 {
            let target = rawFn & 0x3FFF_FFFF
            if target % 4 == 0, target + 16 <= imageSize,
               execRanges.contains(where: { $0.contains(target) }) {
                return target
            }
        }
        if let fo = layout.fileOffset(forVirtualAddress: rawFn),
           fo % 4 == 0, fo + 16 <= imageSize,
           execRanges.contains(where: { $0.contains(fo) }) {
            return fo
        }
        return nil
    }

    // MARK: - Shim Assembly

    /// Builds the 80-word combined trampoline:
    /// - words `[0 ..< 33]`: `set_bulk_attachments` (`0xa0` -> `0x90`, masks `dirtyMask & 0x3ffff`)
    /// - words `[33 ..< 80]`: `get_bulk_attachments` (`0x90` -> `0xa0`, zeroes `[0x74..0x9f]`)
    ///
    /// Every instruction word below has been round-trip decoded with `otool -t -V`.
    private func buildCombinedShim(
        site: BulkAttachmentSite,
        cave: UInt64,
        layout: MachOLayout
    ) throws -> [UInt32] {
        let setWords = try buildSetBulkShim(cave: cave, inner27: site.inner27Offset, layout: layout)
        let getCave = cave + Self.setBulkShimWordCount * 4
        let getWords = try buildGetBulkShim(cave: getCave, inner28: site.inner28Offset, layout: layout)
        let combined = setWords + getWords
        precondition(UInt64(combined.count) == Self.totalShimWordCount)
        return combined
    }

    private func buildSetBulkShim(
        cave: UInt64,
        inner27: UInt64,
        layout: MachOLayout
    ) throws -> [UInt32] {
        // Stack frame (0xb0 bytes):
        //   [sp + 0x00 .. 0x8f]: translated 0x90-byte 22H390 input struct
        //   [sp + 0x90 .. 0x9f]: pad
        //   [sp + 0xa0 .. 0xaf]: saved x29, x30
        let blInner = try Self.encodeBranch(
            from: cave + 26 * 4,
            to: inner27,
            link: true,
            layout: layout,
            description: "IOSurface set_bulk shim bl inner27"
        )
        let cbzNull = try Self.encodeCBZ(from: cave + 5 * 4, to: cave + 30 * 4, register: 8, is64Bit: true, nonZero: false, layout: layout)
        let bneSize = try Self.encodeBCond(from: cave + 8 * 4, to: cave + 30 * 4, condition: 1, layout: layout)
        let bneLoop = try Self.encodeBCond(from: cave + 17 * 4, to: cave + 14 * 4, condition: 1, layout: layout)
        let bDone = try Self.encodeBranch(from: cave + 32 * 4, to: cave + 27 * 4, link: false, layout: layout, description: "IOSurface set_bulk bad_arg -> done")

        let words: [UInt32] = [
            0xD503_237F, // [ 0] pacibsp
            0xD102_C3FF, // [ 1] sub   sp, sp, #0xb0
            0xA90A_7BFD, // [ 2] stp   x29, x30, [sp, #0xa0]
            0x9102_83FD, // [ 3] add   x29, sp, #0xa0
            0xF940_1848, // [ 4] ldr   x8, [x2, #0x30]        ; args->structureInput
            cbzNull,     // [ 5] cbz   x8, bad_arg
            0xB940_3849, // [ 6] ldr   w9, [x2, #0x38]        ; args->structureInputSize
            0x7102_813F, // [ 7] cmp   w9, #0xa0
            bneSize,     // [ 8] b.ne  bad_arg
            0xA907_7FFF, // [ 9] stp   xzr, xzr, [sp, #0x70]  ; zero [0x70..0x7f]
            0xA908_7FFF, // [10] stp   xzr, xzr, [sp, #0x80]  ; zero [0x80..0x8f]
            0xAA08_03E9, // [11] mov   x9, x8
            0x9100_03EA, // [12] mov   x10, sp
            0x5280_00EB, // [13] mov   w11, #7                ; 7 * 16 = 0x70 bytes
            0xA8C1_352C, // [14] ldp   x12, x13, [x9], #16
            0xA881_354C, // [15] stp   x12, x13, [x10], #16
            0x7100_056B, // [16] subs  w11, w11, #1
            bneLoop,     // [17] b.ne  [14]
            0xB940_710C, // [18] ldr   w12, [x8, #0x70]
            0xB900_73EC, // [19] str   w12, [sp, #0x70]
            0xF940_490C, // [20] ldr   x12, [x8, #0x90]       ; 24B156 dirtyMask
            0x9240_458C, // [21] and   x12, x12, #0x3ffff     ; clamp to 22H390 bits 0..17
            0xF900_43EC, // [22] str   x12, [sp, #0x80]       ; 22H390 dirtyMask
            0xB940_990C, // [23] ldr   w12, [x8, #0x98]       ; 24B156 surfaceID
            0xB900_8BEC, // [24] str   w12, [sp, #0x88]       ; 22H390 surfaceID
            0x9100_03E1, // [25] mov   x1, sp
            blInner,     // [26] bl    inner27
            0xA94A_7BFD, // [27] ldp   x29, x30, [sp, #0xa0]
            0x9102_C3FF, // [28] add   sp, sp, #0xb0
            0xD65F_0FFF, // [29] retab
            0x5280_5840, // [30] mov   w0, #0x2c2             ; kIOReturnBadArgument
            0x72BC_0000, // [31] movk  w0, #0xe000, lsl #16
            bDone,       // [32] b     [27]
        ]
        precondition(UInt64(words.count) == Self.setBulkShimWordCount)
        return words
    }

    private func buildGetBulkShim(
        cave: UInt64,
        inner28: UInt64,
        layout: MachOLayout
    ) throws -> [UInt32] {
        // Stack frame (0xc0 bytes):
        //   [sp + 0x00 .. 0x8f]: zeroed 0x90-byte 22H390 output buffer
        //   [sp + 0x90 .. 0x97]: tmpSize (0x90)
        //   [sp + 0x98 .. 0x9f]: pad
        //   [sp + 0xa0 .. 0xaf]: saved x19, x20
        //   [sp + 0xb0 .. 0xbf]: saved x29, x30
        let cbzOut = try Self.encodeCBZ(from: cave + 6 * 4, to: cave + 44 * 4, register: 19, is64Bit: true, nonZero: false, layout: layout)
        let bneSize = try Self.encodeBCond(from: cave + 10 * 4, to: cave + 44 * 4, condition: 1, layout: layout)
        let cbzScalar = try Self.encodeCBZ(from: cave + 12 * 4, to: cave + 44 * 4, register: 8, is64Bit: true, nonZero: false, layout: layout)
        let bneZeroLoop = try Self.encodeBCond(from: cave + 18 * 4, to: cave + 16 * 4, condition: 1, layout: layout)
        let blInner = try Self.encodeBranch(
            from: cave + 23 * 4,
            to: inner28,
            link: true,
            layout: layout,
            description: "IOSurface get_bulk shim bl inner28"
        )
        let cbnzErr = try Self.encodeCBZ(from: cave + 24 * 4, to: cave + 40 * 4, register: 0, is64Bit: false, nonZero: true, layout: layout)
        let bneCopyLoop = try Self.encodeBCond(from: cave + 31 * 4, to: cave + 28 * 4, condition: 1, layout: layout)
        let bDone = try Self.encodeBranch(from: cave + 46 * 4, to: cave + 40 * 4, link: false, layout: layout, description: "IOSurface get_bulk bad_arg -> done")

        let words: [UInt32] = [
            0xD503_237F, // [ 0] pacibsp
            0xD103_03FF, // [ 1] sub   sp, sp, #0xc0
            0xA90A_53F3, // [ 2] stp   x19, x20, [sp, #0xa0]
            0xA90B_7BFD, // [ 3] stp   x29, x30, [sp, #0xb0]
            0x9102_C3FD, // [ 4] add   x29, sp, #0xb0
            0xF940_2C53, // [ 5] ldr   x19, [x2, #0x58]       ; args->structureOutput
            cbzOut,      // [ 6] cbz   x19, bad_arg
            0x9101_8054, // [ 7] add   x20, x2, #0x60         ; &args->structureOutputSize
            0xB940_0289, // [ 8] ldr   w9, [x20]
            0x7102_813F, // [ 9] cmp   w9, #0xa0
            bneSize,     // [10] b.ne  bad_arg
            0xF940_1048, // [11] ldr   x8, [x2, #0x20]        ; args->scalarInput
            cbzScalar,   // [12] cbz   x8, bad_arg
            0xB940_0101, // [13] ldr   w1, [x8]               ; surfaceID
            0x9100_03E9, // [14] mov   x9, sp
            0x5280_012A, // [15] mov   w10, #9                ; 9 * 16 = 0x90 bytes
            0xA881_7D3F, // [16] stp   xzr, xzr, [x9], #16
            0x7100_054A, // [17] subs  w10, w10, #1
            bneZeroLoop, // [18] b.ne  [16]
            0x5280_1209, // [19] mov   w9, #0x90
            0xF900_4BE9, // [20] str   x9, [sp, #0x90]
            0x9100_03E2, // [21] mov   x2, sp
            0x9102_43E3, // [22] add   x3, sp, #0x90
            blInner,     // [23] bl    inner28
            cbnzErr,     // [24] cbnz  w0, done               ; preserve error without touching outBuf
            0x9100_03E9, // [25] mov   x9, sp
            0xAA13_03EA, // [26] mov   x10, x19
            0x5280_00EB, // [27] mov   w11, #7                ; 7 * 16 = 0x70 bytes
            0xA8C1_352C, // [28] ldp   x12, x13, [x9], #16
            0xA881_354C, // [29] stp   x12, x13, [x10], #16
            0x7100_056B, // [30] subs  w11, w11, #1
            bneCopyLoop, // [31] b.ne  [28]
            0xB940_73EC, // [32] ldr   w12, [sp, #0x70]
            0xB900_726C, // [33] str   w12, [x19, #0x70]
            0xB900_767F, // [34] str   wzr, [x19, #0x74]
            0xA907_FE7F, // [35] stp   xzr, xzr, [x19, #0x78] ; zero [0x78..0x87]
            0xA908_FE7F, // [36] stp   xzr, xzr, [x19, #0x88] ; zero [0x88..0x97]
            0xF900_4E7F, // [37] str   xzr, [x19, #0x98]      ; zero [0x98..0x9f]
            0x5280_1409, // [38] mov   w9, #0xa0
            0xB900_0289, // [39] str   w9, [x20]              ; *outSize = 0xa0
            0xA94B_7BFD, // [40] ldp   x29, x30, [sp, #0xb0]
            0xA94A_53F3, // [41] ldp   x19, x20, [sp, #0xa0]
            0x9103_03FF, // [42] add   sp, sp, #0xc0
            0xD65F_0FFF, // [43] retab
            0x5280_5840, // [44] mov   w0, #0x2c2             ; kIOReturnBadArgument
            0x72BC_0000, // [45] movk  w0, #0xe000, lsl #16
            bDone,       // [46] b     [40]
        ]
        precondition(UInt64(words.count) == Self.getBulkShimWordCount)
        return words
    }

    // MARK: - Cave Selection

    private func resolvePaddingCave(
        site: BulkAttachmentSite,
        in image: BinaryImage,
        layout: MachOLayout,
        kernelExecRanges: [Range<UInt64>]
    ) throws -> UInt64 {
        let minWords = Self.headSlackWords + Self.totalShimWordCount + Self.tailReserveWords
        var candidates: [(offset: UInt64, words: UInt64)] = []

        for range in kernelExecRanges {
            var cursor = (range.lowerBound + 3) & ~UInt64(3)
            while cursor + 4 <= range.upperBound {
                if try image.readUInt32(at: cursor) == 0 {
                    let runStart = cursor
                    var words: UInt64 = 0
                    while cursor + 4 <= range.upperBound,
                          try image.readUInt32(at: cursor) == 0 {
                        words += 1
                        cursor += 4
                    }
                    if words >= minWords {
                        candidates.append((offset: runStart, words: words))
                    }
                } else {
                    cursor += 4
                }
            }
        }

        candidates.sort { $0.words == $1.words ? $0.offset < $1.offset : $0.words > $1.words }

        for candidate in candidates {
            let cave = candidate.offset + Self.headSlackWords * 4
            let getCave = cave + Self.setBulkShimWordCount * 4
            let canBuild = (try? buildCombinedShim(site: site, cave: cave, layout: layout)) != nil
            let canEnter27 = (try? Self.encodeBranch(from: site.sel27BranchOffset, to: cave, link: false, layout: layout, description: "sel27-to-cave")) != nil
            let canEnter28 = (try? Self.encodeBranch(from: site.sel28BranchOffset, to: getCave, link: false, layout: layout, description: "sel28-to-cave")) != nil
            if canBuild && canEnter27 && canEnter28 {
                return cave
            }
        }

        throw PatchfinderError.noCandidate("reachable padding cave for hybrid IOSurface bulk-attachment shim")
    }

    // MARK: - ARM64 Helpers

    private static func encodeBranch(
        from sourceOffset: UInt64,
        to targetOffset: UInt64,
        link: Bool,
        layout: MachOLayout,
        description: String
    ) throws -> UInt32 {
        guard let srcVM = layout.virtualAddress(forFileOffset: sourceOffset),
              let dstVM = layout.virtualAddress(forFileOffset: targetOffset)
        else {
            throw PatchfinderError.invalidFixture("\(description): unmapped offset")
        }
        let delta = Int64(bitPattern: dstVM &- srcVM)
        guard delta % 4 == 0 else {
            throw PatchfinderError.invalidFixture("\(description): unaligned branch delta")
        }
        let imm26 = delta >> 2
        guard imm26 >= -(1 << 25), imm26 < (1 << 25) else {
            throw PatchfinderError.invalidFixture("\(description): branch target out of ±128 MiB range")
        }
        let opcode: UInt32 = link ? 0x9400_0000 : 0x1400_0000
        return opcode | UInt32(bitPattern: Int32(imm26 & 0x03FF_FFFF))
    }

    private static func encodeCBZ(
        from sourceOffset: UInt64,
        to targetOffset: UInt64,
        register: UInt32,
        is64Bit: Bool,
        nonZero: Bool,
        layout: MachOLayout
    ) throws -> UInt32 {
        guard let srcVM = layout.virtualAddress(forFileOffset: sourceOffset),
              let dstVM = layout.virtualAddress(forFileOffset: targetOffset)
        else {
            throw PatchfinderError.invalidFixture("CBZ/CBNZ unmapped offset")
        }
        let delta = Int64(bitPattern: dstVM &- srcVM)
        guard delta % 4 == 0 else {
            throw PatchfinderError.invalidFixture("CBZ/CBNZ unaligned delta")
        }
        let imm19 = delta >> 2
        guard imm19 >= -(1 << 18), imm19 < (1 << 18) else {
            throw PatchfinderError.invalidFixture("CBZ/CBNZ out of range")
        }
        var base: UInt32 = is64Bit ? 0xB400_0000 : 0x3400_0000
        if nonZero { base |= 0x0100_0000 }
        return base | UInt32(bitPattern: Int32(imm19 & 0x7_FFFF)) << 5 | (register & 0x1F)
    }

    private static func encodeBCond(
        from sourceOffset: UInt64,
        to targetOffset: UInt64,
        condition: UInt32,
        layout: MachOLayout
    ) throws -> UInt32 {
        guard let srcVM = layout.virtualAddress(forFileOffset: sourceOffset),
              let dstVM = layout.virtualAddress(forFileOffset: targetOffset)
        else {
            throw PatchfinderError.invalidFixture("B.cond unmapped offset")
        }
        let delta = Int64(bitPattern: dstVM &- srcVM)
        guard delta % 4 == 0 else {
            throw PatchfinderError.invalidFixture("B.cond unaligned delta")
        }
        let imm19 = delta >> 2
        guard imm19 >= -(1 << 18), imm19 < (1 << 18) else {
            throw PatchfinderError.invalidFixture("B.cond out of range")
        }
        return 0x5400_0000 | (UInt32(bitPattern: Int32(imm19 & 0x7_FFFF)) << 5) | (condition & 0xF)
    }

    private static func decodeUnconditionalBranchTarget(
        word: UInt32,
        at offset: UInt64,
        layout: MachOLayout
    ) -> UInt64? {
        guard (word & 0xFC00_0000) == 0x1400_0000,
              let srcVM = layout.virtualAddress(forFileOffset: offset)
        else {
            return nil
        }
        var imm = Int64(word & 0x03FF_FFFF)
        if (imm & (1 << 25)) != 0 {
            imm -= (1 << 26)
        }
        let targetVM = UInt64(bitPattern: Int64(bitPattern: srcVM) &+ (imm << 2))
        return layout.fileOffset(forVirtualAddress: targetVM)
    }
}
