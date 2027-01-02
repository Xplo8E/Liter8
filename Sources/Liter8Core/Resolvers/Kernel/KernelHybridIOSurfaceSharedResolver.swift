import Foundation

/// Semantically migrates `22H390` `com.apple.iokit.IOSurface`'s shared-memory
/// `IOSurfaceShared` layout (`0xb8` bytes) to the `24B156` (iOS 27) layout (`0xd0` bytes).
///
/// ## Root Cause & Verified `22H390` vs `24B156` ABI Delta
/// `KernelHybridIOSurfaceResolver` bridges only the IOKit external-method IPC structs
/// (`sel[27]`/`sel[28]`, `0xa0 <-> 0x90`). It does NOT adjust the mapped `IOSurfaceShared`
/// struct (`[IOSurface + 0x178]`, PAC discriminator `0xa39b`), whose layout shifted in `24B156`:
///
/// - `+0x00 .. +0x2f`: identical header (`+0x20`, `+0x28`, etc.).
/// - `+0x30`: NEW `isMemoryRegionUsed` (`uint8_t`, 3 bytes pad `+0x31..+0x33`) in `24B156`
///   (`0xfffffff009bf1714: strb w8, [x16, #0x30]`). Left zero here so `IOSurfaceClientIsMemoryRegionUsed`
///   reads `0` instead of byte 0 of `CleanAperture`.
/// - `bulkAttachments`: `22H390` `+0x30 .. +0xa3` (`0x74` B) -> `24B156` `+0x34 .. +0xb7` (`0x84` B).
///   - `YCbCrMatrixIndex`: `22H390` `+0x6a` -> `24B156` `+0x6e`.
///   - `24B156` `IOSurfaceClientGetBulkAttachments` copies `0x84` bytes from `shared + 0x34`.
///   - Live proof on `22H390` + `24B156` (`iPhone11,6`): `IOSurfaceSetBulkAttachments2` writing
///     `CleanAperture = {1000,1, 750,1, 0,1, 0,1}` read back `{1, 750, 1, 0, 1, 0, 1, 0}` (shifted `-4` B);
///     `IOSurfaceSetYCbCrMatrix(7)` landed at `bulk[0x36]` (`shared+0x6a`) instead of `bulk[0x3a]`
///     (`shared+0x6e`); `VTPixelTransferSession(kVTScalingMode_CropSourceToCleanAperture)` and
///     `CGImageSource` JPEG decode both shrank `1000x750` into `976x732` with `35568` green `(0,135,0)`
///     border pixels from `YCbCr=(0,0,0)` padding.
/// - `compressedTileDataRegionMemoryUsed[0..4]`: `22H390` `+0xa4 + 4*p` -> `24B156` `+0xb8 + 4*p`
///   (previously read out-of-bounds past the `0xb8`-byte slab slot).
/// - `IOSurfaceShared` slab slot size (both allocation AND userland mapping):
///   - `alloc_shared_pair`: `22H390` `mov w2, #0xb8` -> `24B156` `mov w2, #0xd0`.
///     The `22H390` slab allocator dynamically computes `0x4000 / slotSize` (`78` slots/16 KiB slab,
///     `78 * 0xd0 = 16224 <= 16384`) and calls `bzero(slot, slotSize)` for the full `0xd0` bytes.
///   - `map_shared_pair`: `22H390` `mov w5, #0xb8` -> `24B156` `mov w5, #0xd0`.
///     `map_slot` computes `mappedSlabBase + slotIndex * x20` (`x20 = w5`); leaving `w5` at `#0xb8`
///     while allocating at `#0xd0` shifts every userland `IOSurfaceClient->shared` pointer with
///     `slotIndex >= 1` backward by `-0x18 * slotIndex` bytes into earlier slots, corrupting
///     `isTiled` (`+0x14`, ~10% random `nil` Metal textures -> `PosterBoard` crashes),
///     `pixelSizeCastingAllowed` (`+0x2c`, `IOGPUMetalTexture.cold.4` aborts), `bulkAttachments`
///     (`+0x34`, JPEG green padding), and `YCbCrMatrixIndex` (`+0x6e`).
///
/// ## Patch Strategy
/// Pure in-place 4-byte edits strictly inside `com.apple.iokit.IOSurface.__TEXT_EXEC,__text`.
/// Zero code caves, zero hardcoded runtime offsets, bijective idempotency, and strict
/// fail-closed validation on missing/ambiguous anchors, mixed stock/patched state, or
/// unexpected encodings.
///
/// ## ARM64 Unaligned-Access Safety
/// Shifting `0x30/0x50/0x70` (16B) and `0x60/0x68/0x80` (8B) by `+4` removes natural
/// alignment for scaled unsigned-immediate `ldr`/`str` encodings. Those instructions are
/// converted to unscaled `ldur`/`stur` (9-bit signed byte offset `[-256, 255]`). The
/// `IOSurfaceShared` slab is mapped as Normal cached memory (not Device memory), where
/// unaligned scalar/SIMD loads and stores are architecturally valid on ARM64.
/// `ldp w9, w10, [x16, #0x80]` -> `#0x84` remains 4-byte aligned and stays scaled.
public struct KernelHybridIOSurfaceSharedResolver: Sendable {
    public static let name = "kernel-hybrid-iosurface-shared"

    private static let ioSurfaceKextName = "com.apple.iokit.IOSurface"
    private static let sharedPACDiscriminator: UInt32 = 0xA39B // movk xN, #0xa39b, lsl #48
    private static let sharedPtrFieldOffset: UInt64 = 0x178
    private static let unrelatedArrayFieldOffset: UInt64 = 0x2F0

    private static let slotSizeIOS18: UInt32 = 0xB8
    private static let slotSizeIOS27: UInt32 = 0xD0
    private static let pool2Size: UInt32 = 0x40
    private static let slabPageSize: UInt32 = 0x4000

    private static let bulkStartIOS18: Int = 0x30
    private static let bulkEndIOS18: Int = 0xA4
    private static let tileEndIOS18: Int = 0xB8
    private static let bulkDelta: Int = 0x04
    private static let tileDelta: Int = 0x14

    private static let bulkStartIOS27: Int = bulkStartIOS18 + bulkDelta // 0x34
    private static let bulkEndIOS27: Int = bulkEndIOS18 + bulkDelta     // 0xA8
    private static let tileStartIOS27: Int = bulkEndIOS18 + tileDelta   // 0xB8
    private static let tileEndIOS27: Int = tileEndIOS18 + tileDelta     // 0xCC

    private static let movW2B8: UInt32 = 0x5280_1702 // mov w2, #0xb8
    private static let movW2D0: UInt32 = 0x5280_1A02 // mov w2, #0xd0
    private static let movW240: UInt32 = 0x5280_0802 // mov w2, #0x40
    private static let movW5B8: UInt32 = 0x5280_1705 // mov w5, #0xb8
    private static let movW5D0: UInt32 = 0x5280_1A05 // mov w5, #0xd0
    private static let movW540: UInt32 = 0x5280_0805 // mov w5, #0x40
    private static let movW41001: UInt32 = 0x5282_0024 // mov w4, #0x1001
    private static let movX20X5: UInt32 = 0xAA05_03F4  // mov x20, x5
    private static let movW9W25: UInt32 = 0x2A19_03E9  // mov w9, w25
    private static let maddX8X9X20X8: UInt32 = 0x9B14_2128 // madd x8, x9, x20, x8
    private static let strX8AtX9: UInt32 = 0xF900_0128 // str x8, [x9]
    private static let movW91000: UInt32 = 0x5282_0009 // mov w9, #0x1000
    private static let strW9Off28: UInt32 = 0xB900_2909 // str w9, [x8, #0x28]
    private static let strW22Off20: UInt32 = 0xB900_2116 // str w22, [x8, #0x20]
    private static let movW84000: UInt32 = 0x5288_0008 // mov w8, #0x4000
    private static let udivX8X8X20: UInt32 = 0x9AD4_0908 // udiv x8, x8, x20
    private static let maddX0X9X20X8: UInt32 = 0x9B14_2120 // madd x0, x9, x20, x8
    private static let movX1X20: UInt32 = 0xAA14_03E1 // mov x1, x20

    private static let pacibsp: UInt32 = 0xD503_237F
    private static let retab: UInt32 = 0xD65F_0FFF
    private static let retWord: UInt32 = 0xD65F_03C0

    public init() {}

    public func resolve(in image: BinaryImage) throws -> [PatchRecord] {
        let layout = try MachOLayout(image: image)
        let textRanges = try resolveIOSurfaceTextExec(in: image, layout: layout)
        let allocator = try locateAllocatorSite(in: image, layout: layout, textRanges: textRanges)
        let isAlreadyApplied = allocator.currentWord == Self.movW2D0
        let mapSlotSite = try locateMapSlotSizeSite(in: image, layout: layout, textRanges: textRanges)
        let mapAlreadyApplied = mapSlotSite.currentWord == Self.movW5D0
        guard mapAlreadyApplied == isAlreadyApplied else {
            throw PatchfinderError.noCandidate(
                "Mixed IOSurfaceShared alloc/map slot-size state: alloc=\(isAlreadyApplied ? "0xd0" : "0xb8"), map=\(mapAlreadyApplied ? "0xd0" : "0xb8")"
            )
        }

        let fieldPatches = try locateAndTransformFieldSites(
            in: image,
            layout: layout,
            textRanges: textRanges,
            alreadyApplied: isAlreadyApplied
        )
        guard !fieldPatches.isEmpty else {
            throw PatchfinderError.missingAnchor("IOSurfaceShared field-access sites (>= 0x30)")
        }

        // Verify at least one bulk-attachment shift (+0x30..+0xa3) and one compressed-tile shift (+0xa4..+0xb7).
        guard fieldPatches.contains(where: { $0.delta == Self.bulkDelta }) else {
            throw PatchfinderError.missingAnchor("IOSurfaceShared bulkAttachments shift sites")
        }
        guard fieldPatches.contains(where: { $0.delta == Self.tileDelta }) else {
            throw PatchfinderError.missingAnchor("IOSurfaceShared compressedTileDataRegionMemoryUsed shift sites")
        }

        var records: [PatchRecord] = []
        records.reserveCapacity(fieldPatches.count + 2)

        records.append(PatchRecord(
            id: "kernel.hybrid-iosurface-shared.alloc-size",
            component: "kernelcache",
            offset: allocator.movOffset,
            original: Self.movW2B8,
            replacement: Self.movW2D0,
            summary: "Grow IOSurfaceShared slab slot size from 0xb8 to 0xd0 for iOS 27 layout",
            evidence: [
                "alloc_shared_pair mov w2 @ \(allocator.movOffset.hex) -> slab_alloc @ \(allocator.slabAllocOffset.hex)",
                "slab_alloc verified with 0x4000/slotSize capacity division and full-slot bzero",
            ]
        ))
        records.append(PatchRecord(
            id: "kernel.hybrid-iosurface-shared.map-slot-size",
            component: "kernelcache",
            offset: mapSlotSite.movOffset,
            original: Self.movW5B8,
            replacement: Self.movW5D0,
            summary: "Grow IOSurfaceShared userland mapping stride from 0xb8 to 0xd0 for iOS 27 layout",
            evidence: [
                "map_shared_pair mov w5 @ \(mapSlotSite.movOffset.hex) -> map_slot @ \(mapSlotSite.mapSlotOffset.hex)",
                "map_slot verified with x20=x5 slot-index madd and paired 0x40 pool call",
            ]
        ))

        for patch in fieldPatches.sorted(by: { $0.offset < $1.offset }) {
            let role = patch.delta == Self.tileDelta ? "tile-used" : "bulk"
            records.append(PatchRecord(
                id: "kernel.hybrid-iosurface-shared.\(role).\(patch.offset.hex)",
                component: "kernelcache",
                offset: patch.offset,
                original: patch.original,
                replacement: patch.replacement,
                summary: "Shift IOSurfaceShared \(role) offset \(patch.oldOffset.hex) -> \(patch.newOffset.hex) (\(patch.encodingNote))",
                evidence: [
                    "com.apple.iokit.IOSurface __TEXT_EXEC @ \(patch.offset.hex)",
                    "authenticated IOSurfaceShared (PAC 0xa39b) access",
                ]
            ))
        }

        return records
    }

    // MARK: - Segment Discovery

    private func resolveIOSurfaceTextExec(in image: BinaryImage, layout: MachOLayout) throws -> [Range<UInt64>] {
        let commandCount = try image.readUInt32(at: 16)
        var commandOffset: UInt64 = 32
        var ioSurfaceHeader: UInt64?

        for _ in 0..<commandCount {
            guard commandOffset + 8 <= image.count else { break }
            let cmd = try image.readUInt32(at: commandOffset)
            let cmdSize = UInt64(try image.readUInt32(at: commandOffset + 4))
            guard cmdSize >= 8, commandOffset + cmdSize <= image.count else { break }
            if cmd == 0x8000_0035 { // LC_FILESET_ENTRY
                let fileOffset = try image.readUInt64(at: commandOffset + 16)
                let nameOffset = UInt64(try image.readUInt32(at: commandOffset + 24))
                if nameOffset < cmdSize {
                    let raw = try image.bytes(at: commandOffset + nameOffset, count: Int(cmdSize - nameOffset))
                    let entryName = String(decoding: raw.prefix { $0 != 0 }, as: UTF8.self)
                    if entryName == Self.ioSurfaceKextName {
                        ioSurfaceHeader = fileOffset
                        break
                    }
                }
            }
            commandOffset += cmdSize
        }

        if let header = ioSurfaceHeader {
            let ranges = try textExecRanges(inMachOAt: header, image: image)
            guard !ranges.isEmpty else {
                throw PatchfinderError.missingAnchor("\(Self.ioSurfaceKextName) __TEXT_EXEC")
            }
            return ranges
        }

        // Standalone / synthetic Mach-O fallback (no LC_FILESET_ENTRY).
        guard !layout.executableFileRanges.isEmpty else {
            throw PatchfinderError.missingAnchor("__TEXT_EXEC")
        }
        return layout.executableFileRanges
    }

    private func textExecRanges(inMachOAt headerOffset: UInt64, image: BinaryImage) throws -> [Range<UInt64>] {
        guard headerOffset + 32 <= image.count,
              try image.readUInt32(at: headerOffset) == 0xFEED_FACF
        else { return [] }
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
                if segName == "__TEXT_EXEC", fileSize > 0, fileOff + fileSize <= image.count {
                    ranges.append(fileOff..<(fileOff + fileSize))
                }
            }
            cursor += cmdSize
        }
        return ranges
    }

    // MARK: - Allocator Discovery

    private struct AllocatorSite {
        let movOffset: UInt64
        let currentWord: UInt32
        let slabAllocOffset: UInt64
    }

    private func locateAllocatorSite(
        in image: BinaryImage,
        layout: MachOLayout,
        textRanges: [Range<UInt64>]
    ) throws -> AllocatorSite {
        var matches: [AllocatorSite] = []

        for range in textRanges {
            var cursor = (range.lowerBound + 3) & ~UInt64(3)
            while cursor + 4 <= range.upperBound {
                let word = try image.readUInt32(at: cursor)
                if word == Self.movW2B8 || word == Self.movW2D0,
                   let site = try verifyAllocatorSite(movOffset: cursor, word: word, in: image, layout: layout, textRanges: textRanges) {
                    matches.append(site)
                }
                cursor += 4
            }
        }

        guard matches.count == 1, let only = matches.first else {
            if matches.isEmpty {
                throw PatchfinderError.noCandidate("IOSurfaceShared slab allocator mov w2, #0xb8/#0xd0")
            }
            throw PatchfinderError.ambiguousCandidate(
                "IOSurfaceShared slab allocator mov w2, #0xb8/#0xd0",
                offsets: matches.map(\.movOffset)
            )
        }
        return only
    }

    private func verifyAllocatorSite(
        movOffset: UInt64,
        word: UInt32,
        in image: BinaryImage,
        layout: MachOLayout,
        textRanges: [Range<UInt64>]
    ) throws -> AllocatorSite? {
        // Expect `bl slab_alloc` within +4..+12 bytes.
        var bl1Offset: UInt64?
        var slabAllocTarget: UInt64?
        for delta in stride(from: UInt64(4), through: 12, by: 4) {
            let pos = movOffset + delta
            guard pos + 4 <= image.count else { return nil }
            let w = try image.readUInt32(at: pos)
            if let target = Self.decodeBLTarget(word: w, at: pos, layout: layout),
               textRanges.contains(where: { $0.contains(target) }) {
                bl1Offset = pos
                slabAllocTarget = target
                break
            }
        }
        guard let bl1 = bl1Offset, let slabAlloc = slabAllocTarget else { return nil }

        // Require the matching second pool call (`mov w2, #0x40; ...; bl slab_alloc`) and header init
        // (`mov w9, #0x1000; str w9, [x8, #0x28]; ...; str w22, [x8, #0x20]`) within +0x80 bytes.
        let windowEnd = min(UInt64(image.count), bl1 + 0x80)
        var saw1000 = false
        var sawStr28 = false
        var sawStr20 = false
        var sawMov40 = false
        var sawSecondCall = false

        var cursor = bl1 + 4
        while cursor + 4 <= windowEnd {
            let w = try image.readUInt32(at: cursor)
            if w == Self.movW91000 { saw1000 = true }
            if w == Self.strW9Off28 { sawStr28 = true }
            if w == Self.strW22Off20 { sawStr20 = true }
            if w == Self.movW240 { sawMov40 = true }
            if sawMov40,
               let target = Self.decodeBLTarget(word: w, at: cursor, layout: layout),
               target == slabAlloc {
                sawSecondCall = true
                break
            }
            cursor += 4
        }

        guard saw1000, sawStr28, sawStr20, sawSecondCall else { return nil }
        guard try verifySlabAllocZerosFullSlot(at: slabAlloc, in: image, layout: layout) else {
            return nil
        }

        return AllocatorSite(movOffset: movOffset, currentWord: word, slabAllocOffset: slabAlloc)
    }

    private func verifySlabAllocZerosFullSlot(
        at offset: UInt64,
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> Bool {
        let scanEnd = min(UInt64(image.count), offset + 0x240)
        var saw4000 = false
        var sawUdiv = false
        var sawMadd = false
        var sawMovLen = false
        var sawBzeroBL = false

        var cursor = offset
        while cursor + 4 <= scanEnd {
            let w = try image.readUInt32(at: cursor)
            if w == Self.movW84000 { saw4000 = true }
            if saw4000, w == Self.udivX8X8X20 { sawUdiv = true }
            if sawUdiv, w == Self.maddX0X9X20X8 { sawMadd = true }
            if sawMadd, w == Self.movX1X20 { sawMovLen = true }
            if sawMovLen, Self.decodeBLTarget(word: w, at: cursor, layout: layout) != nil {
                sawBzeroBL = true
                break
            }
            cursor += 4
        }
        return saw4000 && sawUdiv && sawMadd && sawMovLen && sawBzeroBL
    }

    // MARK: - Userland Mapping Stride Discovery

    private struct MapSlotSite {
        let movOffset: UInt64
        let currentWord: UInt32
        let mapSlotOffset: UInt64
    }

    private func locateMapSlotSizeSite(
        in image: BinaryImage,
        layout: MachOLayout,
        textRanges: [Range<UInt64>]
    ) throws -> MapSlotSite {
        var matches: [MapSlotSite] = []

        for range in textRanges {
            var cursor = (range.lowerBound + 3) & ~UInt64(3)
            while cursor + 4 <= range.upperBound {
                let word = try image.readUInt32(at: cursor)
                if word == Self.movW5B8 || word == Self.movW5D0,
                   let site = try verifyMapSlotSite(
                       movOffset: cursor,
                       word: word,
                       in: image,
                       layout: layout,
                       minOffset: range.lowerBound,
                       textRanges: textRanges
                   ) {
                    matches.append(site)
                }
                cursor += 4
            }
        }

        guard matches.count == 1, let only = matches.first else {
            if matches.isEmpty {
                throw PatchfinderError.noCandidate("IOSurfaceShared map_shared_pair mov w5, #0xb8/#0xd0")
            }
            throw PatchfinderError.ambiguousCandidate(
                "IOSurfaceShared map_shared_pair mov w5, #0xb8/#0xd0",
                offsets: matches.map(\.movOffset)
            )
        }
        return only
    }

    private func verifyMapSlotSite(
        movOffset: UInt64,
        word: UInt32,
        in image: BinaryImage,
        layout: MachOLayout,
        minOffset: UInt64,
        textRanges: [Range<UInt64>]
    ) throws -> MapSlotSite? {
        // Expect preceding `ldr x0, [xN, #0xf8]` (shared pool) and `mov w4, #0x1001` within -0x24..-4 bytes.
        let preStart = movOffset >= 0x24 ? max(minOffset, movOffset - 0x24) : minOffset
        var sawPoolF8 = false
        var sawMapOpts = false
        var preCursor = preStart
        while preCursor < movOffset {
            let w = try image.readUInt32(at: preCursor)
            if (w & 0xFFFF_FC1F) == 0xF940_7C00 { sawPoolF8 = true }  // ldr x0, [xN, #0xf8]
            if w == Self.movW41001 { sawMapOpts = true }
            preCursor += 4
        }
        guard sawPoolF8, sawMapOpts else { return nil }

        // Expect `bl map_slot` within +4..+12 bytes.
        var bl1Offset: UInt64?
        var mapSlotTarget: UInt64?
        for delta in stride(from: UInt64(4), through: 12, by: 4) {
            let pos = movOffset + delta
            guard pos + 4 <= image.count else { return nil }
            let w = try image.readUInt32(at: pos)
            if let target = Self.decodeBLTarget(word: w, at: pos, layout: layout),
               textRanges.contains(where: { $0.contains(target) }) {
                bl1Offset = pos
                mapSlotTarget = target
                break
            }
        }
        guard let bl1 = bl1Offset, let mapSlot = mapSlotTarget else { return nil }

        // Require the paired second pool call (`ldr x0, [xN, #0x100]; ...; mov w5, #0x40; ...; bl map_slot`) within +0x80 bytes.
        let windowEnd = min(UInt64(image.count), bl1 + 0x80)
        var sawPool100 = false
        var sawMov540 = false
        var sawSecondCall = false
        var cursor = bl1 + 4
        while cursor + 4 <= windowEnd {
            let w = try image.readUInt32(at: cursor)
            if (w & 0xFFFF_FC1F) == 0xF940_8000 { sawPool100 = true } // ldr x0, [xN, #0x100]
            if sawPool100, w == Self.movW540 { sawMov540 = true }
            if sawMov540,
               let target = Self.decodeBLTarget(word: w, at: cursor, layout: layout),
               target == mapSlot {
                sawSecondCall = true
                break
            }
            cursor += 4
        }

        guard sawSecondCall else { return nil }
        guard try verifyMapSlotMultipliesIndex(at: mapSlot, in: image) else {
            return nil
        }

        return MapSlotSite(movOffset: movOffset, currentWord: word, mapSlotOffset: mapSlot)
    }

    private func verifyMapSlotMultipliesIndex(at offset: UInt64, in image: BinaryImage) throws -> Bool {
        let scanEnd = min(UInt64(image.count), offset + 0x200)
        var sawSlotSizeCopy = false
        var sawSlabCountLoad = false
        var sawIndexCopy = false
        var sawMadd = false
        var sawStore = false

        var cursor = offset
        while cursor + 4 <= scanEnd {
            let w = try image.readUInt32(at: cursor)
            if w == Self.movX20X5 { sawSlotSizeCopy = true }
            if sawSlotSizeCopy, (w & 0xFFC0_0000) == 0xB940_0000, ((w >> 10) & 0xFFF) * 4 == 0x20 {
                sawSlabCountLoad = true
            }
            if sawSlabCountLoad, w == Self.movW9W25 { sawIndexCopy = true }
            if sawIndexCopy, w == Self.maddX8X9X20X8 { sawMadd = true }
            if sawMadd, w == Self.strX8AtX9 {
                sawStore = true
                break
            }
            cursor += 4
        }
        return sawSlotSizeCopy && sawSlabCountLoad && sawIndexCopy && sawMadd && sawStore
    }

    // MARK: - Field-Access Discovery & Shift

    private struct FieldPatch {
        let offset: UInt64
        let original: UInt32
        let replacement: UInt32
        let oldOffset: Int
        let newOffset: Int
        let delta: Int
        let encodingNote: String
    }

    private func locateAndTransformFieldSites(
        in image: BinaryImage,
        layout: MachOLayout,
        textRanges: [Range<UInt64>],
        alreadyApplied: Bool
    ) throws -> [FieldPatch] {
        var patchesByOffset: [UInt64: FieldPatch] = [:]

        for range in textRanges {
            var cursor = (range.lowerBound + 3) & ~UInt64(3)
            while cursor + 4 <= range.upperBound {
                let w = try image.readUInt32(at: cursor)
                if Self.isMovkA39B(w) {
                    // Find autda within 1..4 instructions after movk.
                    var autReg: Int?
                    var startOffset: UInt64 = 0
                    for step in 1...4 {
                        let pos = cursor + UInt64(step * 4)
                        guard pos + 4 <= range.upperBound else { break }
                        let wk = try image.readUInt32(at: pos)
                        if Self.isPACDA(wk) {
                            autReg = nil
                            break
                        }
                        if let rd = Self.decodeAUTDA(wk, modifierReg: Int(w & 0x1F)) {
                            autReg = rd
                            startOffset = pos + 4
                            break
                        }
                    }

                    if let rootReg = autReg,
                       !(try isUnrelatedArrayPointerLoad(before: cursor, in: image, minOffset: range.lowerBound)) {
                        try scanAuthenticatedWindow(
                            from: startOffset,
                            end: min(range.upperBound, startOffset + 80 * 4),
                            rootReg: rootReg,
                            alreadyApplied: alreadyApplied,
                            in: image,
                            patchesByOffset: &patchesByOffset
                        )
                    }
                }
                cursor += 4
            }
        }

        return Array(patchesByOffset.values)
    }

    /// Excludes the unrelated `[obj, #0x2f0]` 5-element array pointer that also reuses PAC tag `0xa39b`.
    private func isUnrelatedArrayPointerLoad(before movkOffset: UInt64, in image: BinaryImage, minOffset: UInt64) throws -> Bool {
        var sawSharedLoad = false
        var sawArrayLoad = false
        let start = movkOffset >= 24 ? max(minOffset, movkOffset - 24) : minOffset
        var pos = start
        while pos < movkOffset {
            let w = try image.readUInt32(at: pos)
            if (w & 0xFFC0_0000) == 0xF940_0000 { // ldr xRt, [xRn, #imm]
                let imm = UInt64((w >> 10) & 0xFFF) * 8
                if imm == Self.sharedPtrFieldOffset { sawSharedLoad = true }
                if imm == Self.unrelatedArrayFieldOffset { sawArrayLoad = true }
            }
            pos += 4
        }
        return sawArrayLoad && !sawSharedLoad
    }

    private func scanAuthenticatedWindow(
        from start: UInt64,
        end: UInt64,
        rootReg: Int,
        alreadyApplied: Bool,
        in image: BinaryImage,
        patchesByOffset: inout [UInt64: FieldPatch]
    ) throws {
        // Maps register -> true if it directly holds IOSurfaceShared base (offset 0), false if removed/overwritten.
        // Derived pointers (e.g. `add x8, x16, #0x30`) are NOT inserted, so subsequent `[x8, #sub]` are never double-shifted.
        var baseRegs: Set<Int> = [rootReg]
        var pos = start

        while pos + 4 <= end {
            let w = try image.readUInt32(at: pos)
            if w == Self.pacibsp || w == Self.retab || w == Self.retWord {
                break
            }

            // Calls clobber caller-saved x0..x18.
            if (w & 0xFC00_0000) == 0x9400_0000 || (w & 0xFFFF_FC1F) == 0xD63F_0000 {
                for r in 0...18 { baseRegs.remove(r) }
                if baseRegs.isEmpty { break }
                pos += 4
                continue
            }

            // MOV (register): ORR Xd, XZR, Xm
            if (w & 0xFFE0_FFE0) == 0xAA00_03E0 {
                let rd = Int(w & 0x1F)
                let rm = Int((w >> 16) & 0x1F)
                if baseRegs.contains(rm) {
                    baseRegs.insert(rd)
                } else {
                    baseRegs.remove(rd)
                }
                pos += 4
                continue
            }

            // ADD (64-bit immediate, shift=0)
            if (w & 0xFFC0_0000) == 0x9100_0000 {
                let rd = Int(w & 0x1F)
                let rn = Int((w >> 5) & 0x1F)
                let imm = Int((w >> 10) & 0xFFF)
                if baseRegs.contains(rn) {
                    if imm == 0 {
                        baseRegs.insert(rd)
                    } else {
                        if let patch = try handleCandidate(offset: pos, word: w, byteOffset: imm, alreadyApplied: alreadyApplied) {
                            try recordPatch(patch, into: &patchesByOffset)
                        }
                        baseRegs.remove(rd)
                    }
                } else {
                    baseRegs.remove(rd)
                }
                pos += 4
                continue
            }

            // Unsigned-immediate LDR/STR (GP 8/16/32/64 or SIMD/FP 8/16/32/64/128)
            if (w & 0x3B00_0000) == 0x3900_0000 {
                let size = Int((w >> 30) & 3)
                let isVec = ((w >> 26) & 1) == 1
                let opc = Int((w >> 22) & 3)
                let rn = Int((w >> 5) & 0x1F)
                let rt = Int(w & 0x1F)
                let scale = (isVec && (opc & 2) == 2) ? 4 : size
                let imm = Int((w >> 10) & 0xFFF) << scale
                let isLoad = (opc & 1) == 1
                if baseRegs.contains(rn) {
                    if let patch = try handleCandidate(offset: pos, word: w, byteOffset: imm, alreadyApplied: alreadyApplied) {
                        try recordPatch(patch, into: &patchesByOffset)
                    }
                }
                if isLoad && !isVec {
                    baseRegs.remove(rt)
                }
                pos += 4
                continue
            }

            // Unscaled-immediate LDUR/STUR (GP or SIMD/FP)
            if (w & 0x3B20_0C00) == 0x3800_0000 {
                let isVec = ((w >> 26) & 1) == 1
                let opc = Int((w >> 22) & 3)
                var imm9 = Int((w >> 12) & 0x1FF)
                if (imm9 & 0x100) != 0 { imm9 -= 0x200 }
                let rn = Int((w >> 5) & 0x1F)
                let rt = Int(w & 0x1F)
                let isLoad = (opc & 1) == 1
                if baseRegs.contains(rn) {
                    if let patch = try handleCandidate(offset: pos, word: w, byteOffset: imm9, alreadyApplied: alreadyApplied) {
                        try recordPatch(patch, into: &patchesByOffset)
                    }
                }
                if isLoad && !isVec {
                    baseRegs.remove(rt)
                }
                pos += 4
                continue
            }

            // Signed-offset LDP/STP
            if (w & 0x3B80_0000) == 0x2900_0000 {
                let opc = Int((w >> 30) & 3)
                let isVec = ((w >> 26) & 1) == 1
                let isLoad = ((w >> 22) & 1) == 1
                let scale = isVec ? (2 + opc) : ((opc & 2) != 0 ? 3 : 2)
                var imm7 = Int((w >> 15) & 0x7F)
                if (imm7 & 0x40) != 0 { imm7 -= 0x80 }
                let imm = imm7 << scale
                let rn = Int((w >> 5) & 0x1F)
                let rt = Int(w & 0x1F)
                let rt2 = Int((w >> 10) & 0x1F)
                if baseRegs.contains(rn) {
                    if let patch = try handleCandidate(offset: pos, word: w, byteOffset: imm, alreadyApplied: alreadyApplied) {
                        try recordPatch(patch, into: &patchesByOffset)
                    }
                }
                if isLoad && !isVec {
                    baseRegs.remove(rt)
                    baseRegs.remove(rt2)
                }
                pos += 4
                continue
            }

            if baseRegs.isEmpty { break }
            pos += 4
        }
    }

    private func recordPatch(_ patch: FieldPatch, into map: inout [UInt64: FieldPatch]) throws {
        if let existing = map[patch.offset] {
            guard existing.original == patch.original, existing.replacement == patch.replacement else {
                throw PatchfinderError.noCandidate(
                    "Conflicting IOSurfaceShared patch computed at \(patch.offset.hex)"
                )
            }
            return
        }
        map[patch.offset] = patch
    }

    private func handleCandidate(
        offset: UInt64,
        word: UInt32,
        byteOffset: Int,
        alreadyApplied: Bool
    ) throws -> FieldPatch? {
        if byteOffset < Self.bulkStartIOS18 {
            return nil
        }

        if !alreadyApplied {
            guard byteOffset < Self.tileEndIOS18 else {
                throw PatchfinderError.noCandidate(
                    "Unexpected stock IOSurfaceShared offset \(byteOffset.hex) at \(offset.hex)"
                )
            }
            let delta = byteOffset >= Self.bulkEndIOS18 ? Self.tileDelta : Self.bulkDelta
            let encoded = try Self.rewriteOffset(word: word, oldOffset: byteOffset, newOffset: byteOffset + delta, promotingUnscaled: false)
            return FieldPatch(
                offset: offset,
                original: word,
                replacement: encoded.word,
                oldOffset: byteOffset,
                newOffset: byteOffset + delta,
                delta: delta,
                encodingNote: encoded.note
            )
        } else {
            // Already-applied mode: validate strictly inside shifted ranges and invert to exact stock word.
            let delta: Int
            if byteOffset >= Self.bulkStartIOS27 && byteOffset < Self.bulkEndIOS27 {
                delta = Self.bulkDelta
            } else if byteOffset >= Self.tileStartIOS27 && byteOffset < Self.tileEndIOS27 {
                delta = Self.tileDelta
            } else {
                throw PatchfinderError.noCandidate(
                    "Partial or corrupt patched IOSurfaceShared offset \(byteOffset.hex) at \(offset.hex)"
                )
            }
            let origOffset = byteOffset - delta
            let decoded = try Self.rewriteOffset(word: word, oldOffset: byteOffset, newOffset: origOffset, promotingUnscaled: true)
            let forwardNote = (decoded.note.hasPrefix("to-scaled-")
                ? decoded.note.replacingOccurrences(of: "to-scaled-", with: "to-unscaled-")
                : decoded.note)
            return FieldPatch(
                offset: offset,
                original: decoded.word,
                replacement: word,
                oldOffset: origOffset,
                newOffset: byteOffset,
                delta: delta,
                encodingNote: forwardNote
            )
        }
    }

    // MARK: - ARM64 Encoding Helpers

    private static func rewriteOffset(
        word: UInt32,
        oldOffset: Int,
        newOffset: Int,
        promotingUnscaled: Bool
    ) throws -> (word: UInt32, note: String) {
        // ADD (64-bit immediate, shift=0)
        if (word & 0xFFC0_0000) == 0x9100_0000 {
            guard (0...0xFFF).contains(newOffset) else {
                throw PatchfinderError.noCandidate("ADD immediate out of range: \(newOffset.hex)")
            }
            let out = (word & ~0x003F_FC00) | (UInt32(newOffset) << 10)
            return (out, "add")
        }

        // Unsigned-immediate LDR/STR -> scaled if aligned, else unscaled LDUR/STUR.
        if (word & 0x3B00_0000) == 0x3900_0000 {
            let size = (word >> 30) & 3
            let isVec = (word >> 26) & 1
            let opc = (word >> 22) & 3
            let rn = (word >> 5) & 0x1F
            let rt = word & 0x1F
            let scale = (isVec == 1 && (opc & 2) == 2) ? 4 : Int(size)
            let align = 1 << scale
            if newOffset >= 0, newOffset % align == 0, (newOffset >> scale) <= 0xFFF {
                let out = (word & ~0x003F_FC00) | (UInt32(newOffset >> scale) << 10)
                return (out, "scaled-\(align)B")
            }
            guard (-256...255).contains(newOffset) else {
                throw PatchfinderError.noCandidate("Unscaled LDUR/STUR offset out of range: \(newOffset.hex)")
            }
            let imm9 = UInt32(bitPattern: Int32(newOffset)) & 0x1FF
            let out = (size << 30) | (0x38 << 24) | (isVec << 26) | (opc << 22) | (imm9 << 12) | (rn << 5) | rt
            return (out, "to-unscaled-\(align)B")
        }

        // Unscaled LDUR/STUR: stay unscaled when shifting forward, and promote back to scaled
        // only when inverting an already-applied image (keeping stock/patched round-trip bijective).
        if (word & 0x3B20_0C00) == 0x3800_0000 {
            let size = (word >> 30) & 3
            let isVec = (word >> 26) & 1
            let opc = (word >> 22) & 3
            let rn = (word >> 5) & 0x1F
            let rt = word & 0x1F
            let scale = (isVec == 1 && (opc & 2) == 2) ? 4 : Int(size)
            let align = 1 << scale
            if promotingUnscaled, align > 1, newOffset >= 0, newOffset % align == 0, (newOffset >> scale) <= 0xFFF {
                let out = (size << 30) | (0x39 << 24) | (isVec << 26) | (opc << 22) | (UInt32(newOffset >> scale) << 10) | (rn << 5) | rt
                return (out, "to-scaled-\(align)B")
            }
            guard (-256...255).contains(newOffset) else {
                throw PatchfinderError.noCandidate("Unscaled LDUR/STUR offset out of range: \(newOffset.hex)")
            }
            let imm9 = UInt32(bitPattern: Int32(newOffset)) & 0x1FF
            let out = (word & ~0x001F_F000) | (imm9 << 12)
            return (out, "unscaled")
        }

        // Signed-offset LDP/STP
        if (word & 0x3B80_0000) == 0x2900_0000 {
            let opc = Int((word >> 30) & 3)
            let isVec = ((word >> 26) & 1) == 1
            let scale = isVec ? (2 + opc) : ((opc & 2) != 0 ? 3 : 2)
            let align = 1 << scale
            guard newOffset % align == 0 else {
                throw PatchfinderError.noCandidate("LDP/STP offset \(newOffset.hex) not aligned to \(align)B")
            }
            let imm7 = newOffset >> scale
            guard (-64...63).contains(imm7) else {
                throw PatchfinderError.noCandidate("LDP/STP imm7 out of range: \(imm7)")
            }
            let encoded = UInt32(bitPattern: Int32(imm7)) & 0x7F
            let out = (word & ~0x003F_8000) | (encoded << 15)
            return (out, "pair-\(align)B")
        }

        throw PatchfinderError.noCandidate("Unsupported IOSurfaceShared instruction word \(word.hex) (offset \(oldOffset.hex))")
    }

    private static func isMovkA39B(_ word: UInt32) -> Bool {
        (word & 0xFFFF_FFE0) == (0xF2F4_7360) // movk xD, #0xa39b, lsl #48
    }

    private static func isPACDA(_ word: UInt32) -> Bool {
        (word & 0xFFFF_FC00) == 0xDAC1_0800
    }

    private static func decodeAUTDA(_ word: UInt32, modifierReg: Int) -> Int? {
        guard (word & 0xFFFF_FC00) == 0xDAC1_1800 else { return nil }
        let rn = Int((word >> 5) & 0x1F)
        guard rn == modifierReg else { return nil }
        return Int(word & 0x1F)
    }

    private static func decodeBLTarget(word: UInt32, at offset: UInt64, layout: MachOLayout) -> UInt64? {
        guard (word & 0xFC00_0000) == 0x9400_0000,
              let srcVM = layout.virtualAddress(forFileOffset: offset)
        else { return nil }
        var imm = Int64(word & 0x03FF_FFFF)
        if (imm & (1 << 25)) != 0 {
            imm -= (1 << 26)
        }
        let targetVM = UInt64(bitPattern: Int64(bitPattern: srcVM) &+ (imm << 2))
        return layout.fileOffset(forVirtualAddress: targetVM)
    }
}

private extension Int {
    var hex: String { String(format: "0x%x", self) }
}
