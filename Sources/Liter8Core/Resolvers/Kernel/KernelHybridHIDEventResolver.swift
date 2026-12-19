import Foundation

/// Semantically bridges `22H390` kernel `IOHIDEvent` serialization
/// (`getLength` / `readBytes` / `appendBytes`) to iOS 27 (`24B156`) `IOKit.framework`
/// userland queue/client expectations (`boot-hybrid-sep`).
///
/// ## Why this is required for iOS 27 userland (`IOKit`) on `22H390` XNU
/// On `24B156`, `IOKit` (`_IOHIDEventQueueDequeueCopy` -> `_IOHIDEventCreateWithBytesInternal`
/// -> `___IOHIDEventCreateWithBytesHelper` with `legacy = 0`) made two breaking wire-format
/// changes relative to `22H390` `IOHIDFamily`:
///
/// 1. **Per-node 28-byte `IOHIDEventQueueHeader` for every child event:**
///    `22H390` `IOHIDEvent::readBytes` emits one 28-byte header at offset `0` and flatly
///    concatenates child `IOHIDEventData` payloads via `IOHIDEvent::appendBytes`, while
///    `getLength` subtracts `0x1c` (`28`) for each child. `24B156` `IOKit` (`w3 == 0`)
///    unconditionally consumes a 28-byte header before **every** event (`index = 0, 1, ...`),
///    causing compound events (`eventCount >= 2`, such as `AOPTouchKext` tap-to-wake) to
///    misparse child payload words as `attributeDataLength` / `eventDataSize` (logged as
///    `backboardd(IOKit) Failed to create event at index=1 , eventDataMaxSize: 139 < eventDataSize: 100663296`)
///    and silently drop events.
/// 2. **Expanded `double`-precision structs and child `depth` propagation:**
///    `24B156` expanded four `IOHIDEventData` structs (`Type 4` Translation `0x1c -> 0x28`,
///    `Type 11` Digitizer `0x68 -> 0xa0`, `Type 17` Pointer `0x20 -> 0x30`, and `Type 37`
///    Collection `0x10 -> 0x18`), converting Q16.16 `int32_t` fixed-point fields
///    (`0x80000000` -> quiet NaN `0x7ff8000000000000`) to `double`. Additionally, `24B156`
///    `IOKit` reconstructs parent/child trees using `out_data->depth` (`[+0xc]`), which
///    `22H390` `IOHIDEvent::appendChild` leaves as `0` and `24B156` `readBytes` sets to
///    `parent->depth + 1`.
///
/// ## Non-invasive, concurrency-safe serialization hook
/// In-kernel HID drivers (`AOPTouchKext`, `AppleSPU`, `AppleM68Buttons`) inspect internal
/// `IOHIDEvent._data` in `22H390` layout before enqueueing. This resolver translates **only**
/// at serialization boundaries (`getLength` / `readBytes` / `appendBytes`) into caller-owned
/// output buffers, without mutating kernel heap objects or introducing global state.
public struct KernelHybridHIDEventResolver: Sendable {
    public static let name = "kernel-hybrid-hid-event"

    private static let shimWordCount: UInt64 = 169
    /// Distinct head slack (`512` words = `0x800` bytes) and tail reserve (`1024` words)
    /// so this cave stays strictly disjoint from `KernelHybridSysctlResolver` (`headSlack = 64`),
    /// `KernelHybridIOMFBResolver` (`headSlack = 256`), and tail-allocated caves.
    private static let headSlackWords: UInt64 = 512
    private static let tailReserveWords: UInt64 = 1024

    // Stock instruction words verified in 22H390 `IOHIDEvent`
    private static let addX20X8_1C: UInt32 = 0x9100_7114      // add x20, x8, #0x1c
    private static let addX8X20X0: UInt32 = 0x8B00_0288       // add x8, x20, x0
    private static let subX20X8_1C: UInt32 = 0xD100_7114      // sub x20, x8, #0x1c
    private static let movX20X8: UInt32 = 0xAA08_03F4         // mov x20, x8

    private static let movX21X1: UInt32 = 0xAA01_03F5         // mov x21, x1
    private static let ldrX1X0_10: UInt32 = 0xF940_0801       // ldr x1, [x0, #0x10]
    private static let ldrW19X1: UInt32 = 0xB940_0033         // ldr w19, [x1]
    private static let cmpX19X2: UInt32 = 0xEB02_027F         // cmp x19, x2
    private static let movX20X2: UInt32 = 0xAA02_03F4         // mov x20, x2
    private static let movX22X0: UInt32 = 0xAA00_03F6         // mov x22, x0
    private static let movX0X21: UInt32 = 0xAA15_03E0         // mov x0, x21
    private static let movX2X19: UInt32 = 0xAA13_03E2         // mov x2, x19
    private static let addX1X21X19: UInt32 = 0x8B13_02A1      // add x1, x21, x19
    private static let subX2X20X19: UInt32 = 0xCB13_0282      // sub x2, x20, x19
    private static let addX19X0X19: UInt32 = 0x8B13_0013      // add x19, x0, x19

    public init() {}

    public func resolve(in image: BinaryImage) throws -> [PatchRecord] {
        let layout = try MachOLayout(image: image)
        let site = try locateHIDSerializationSites(in: image, layout: layout)

        let cave: UInt64
        if let existingCave = site.existingCave {
            cave = existingCave
            let expectedShim = try buildShim(site: site, cave: cave, layout: layout)
            for (index, expectedWord) in expectedShim.enumerated() {
                let actual = try image.readUInt32(at: cave + UInt64(index * 4))
                guard actual == expectedWord else {
                    throw PatchfinderError.noCandidate(
                        "IOHIDEvent hybrid already-applied shim mismatch at word \(index)"
                    )
                }
            }
        } else {
            cave = try resolvePaddingCave(
                site: site,
                in: image,
                layout: layout
            )
        }

        let shimWords = try buildShim(site: site, cave: cave, layout: layout)

        let blGetLengthNode = try Self.encodeDirectBranch(
            from: site.getLengthNodeHookOffset,
            to: cave + UInt64(ShimOffsets.getLengthNode * 4),
            link: true,
            layout: layout,
            description: "IOHIDEvent::getLengthHelper node size -> cave"
        )
        let bReadBytesRoot = try Self.encodeDirectBranch(
            from: site.readBytesTailOffset,
            to: cave + UInt64(ShimOffsets.readBytesRoot * 4),
            link: false,
            layout: layout,
            description: "IOHIDEvent::readBytes tail -> cave depth=0"
        )
        let blComputeOutSize = try Self.encodeDirectBranch(
            from: site.appendComputeSizeOffset,
            to: cave + UInt64(ShimOffsets.computeOutSize * 4),
            link: true,
            layout: layout,
            description: "IOHIDEvent::appendBytes outSize -> cave"
        )
        let blWriteEventData = try Self.encodeDirectBranch(
            from: site.appendWriteDataOffset,
            to: cave + UInt64(ShimOffsets.writeEventData * 4),
            link: true,
            layout: layout,
            description: "IOHIDEvent::appendBytes writeData -> cave"
        )
        let blAppendChild = try Self.encodeDirectBranch(
            from: site.appendChildCallOffset,
            to: cave + UInt64(ShimOffsets.appendChildWithHeader * 4),
            link: true,
            layout: layout,
            description: "IOHIDEvent::appendBytes child -> cave"
        )
        let stockMemcpyBl = try Self.encodeDirectBranch(
            from: site.appendWriteDataOffset,
            to: site.memcpyOffset,
            link: true,
            layout: layout,
            description: "stock bl _memcpy"
        )
        let stockAppendBytesRootB = try Self.encodeDirectBranch(
            from: site.readBytesTailOffset,
            to: site.appendBytesOffset,
            link: false,
            layout: layout,
            description: "stock b appendBytes"
        )
        let stockAppendBytesChildBl = try Self.encodeDirectBranch(
            from: site.appendChildCallOffset,
            to: site.appendBytesOffset,
            link: true,
            layout: layout,
            description: "stock bl appendBytes"
        )

        var records: [PatchRecord] = []
        records.reserveCapacity(Int(Self.shimWordCount) + 6)

        for (index, word) in shimWords.enumerated() {
            records.append(PatchRecord(
                id: "kernel.hybrid-hid-event.shim.\(index)",
                component: "kernelcache",
                offset: cave + UInt64(index * 4),
                original: UInt32(0),
                replacement: word,
                summary: "iOS 27 HID per-node queue header, depth propagation, and struct conversion shim",
                evidence: [
                    "com.apple.kernel __TEXT_EXEC cave @ \(cave.hex)",
                    "shim word \(index)/\(Self.shimWordCount)",
                ]
            ))
        }

        records.append(PatchRecord(
            id: "kernel.hybrid-hid-event.get-length-node",
            component: "kernelcache",
            offset: site.getLengthNodeHookOffset,
            original: Self.addX20X8_1C,
            replacement: blGetLengthNode,
            summary: "Add iOS 27 struct size delta (Types 4/11/17/37) in IOHIDEvent::getLength",
            evidence: ["getLengthHelper @ \(site.getLengthHelperOffset.hex)"]
        ))
        records.append(PatchRecord(
            id: "kernel.hybrid-hid-event.get-length-keep-child-hdr",
            component: "kernelcache",
            offset: site.getLengthKeepChildHeaderOffset,
            original: Self.subX20X8_1C,
            replacement: Self.movX20X8,
            summary: "Preserve per-child 28-byte queue header inside IOHIDEvent::getLength",
            evidence: ["replace `sub x20, x8, #0x1c` with `mov x20, x8` at \(site.getLengthKeepChildHeaderOffset.hex)"]
        ))
        records.append(PatchRecord(
            id: "kernel.hybrid-hid-event.read-bytes-root-depth",
            component: "kernelcache",
            offset: site.readBytesTailOffset,
            original: stockAppendBytesRootB,
            replacement: bReadBytesRoot,
            summary: "Initialize root curDepth=0 before tail-branching to IOHIDEvent::appendBytes",
            evidence: ["readBytes @ \(site.readBytesOffset.hex) -> appendBytes @ \(site.appendBytesOffset.hex)"]
        ))
        records.append(PatchRecord(
            id: "kernel.hybrid-hid-event.append-compute-size",
            component: "kernelcache",
            offset: site.appendComputeSizeOffset,
            original: Self.ldrW19X1,
            replacement: blComputeOutSize,
            summary: "Use expanded iOS 27 event size for buffer capacity check in appendBytes",
            evidence: ["appendBytes @ \(site.appendBytesOffset.hex)"]
        ))
        records.append(PatchRecord(
            id: "kernel.hybrid-hid-event.append-write-data",
            component: "kernelcache",
            offset: site.appendWriteDataOffset,
            original: stockMemcpyBl,
            replacement: blWriteEventData,
            summary: "Convert Q16.16 structs (4/11/17) and expand Type 37 while stamping child depth",
            evidence: ["_memcpy @ \(site.memcpyOffset.hex)"]
        ))
        records.append(PatchRecord(
            id: "kernel.hybrid-hid-event.append-child-header",
            component: "kernelcache",
            offset: site.appendChildCallOffset,
            original: stockAppendBytesChildBl,
            replacement: blAppendChild,
            summary: "Emit 28-byte IOHIDEventQueueHeader and propagate depth+1 for every child event",
            evidence: ["recursive child call @ \(site.appendChildCallOffset.hex)"]
        ))

        return records
    }

    // MARK: - Semantic Discovery

    private struct HIDSites {
        let getLengthOffset: UInt64
        let getLengthHelperOffset: UInt64
        let getLengthNodeHookOffset: UInt64
        let getLengthKeepChildHeaderOffset: UInt64
        let readBytesOffset: UInt64
        let readBytesTailOffset: UInt64
        let appendBytesOffset: UInt64
        let appendComputeSizeOffset: UInt64
        let appendWriteDataOffset: UInt64
        let appendChildCallOffset: UInt64
        let memcpyOffset: UInt64
        let existingCave: UInt64?
    }

    private func locateHIDSerializationSites(
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> HIDSites {
        // 1. Locate `IOHIDEvent::getLength` -> `getLengthHelper`
        let getLengthMatches = try findGetLengthCandidates(in: image, layout: layout)
        guard getLengthMatches.count == 1, let gl = getLengthMatches.first else {
            if getLengthMatches.isEmpty {
                throw PatchfinderError.missingAnchor("IOHIDEvent::getLength semantic pattern")
            }
            throw PatchfinderError.ambiguousCandidate(
                "IOHIDEvent::getLength",
                offsets: getLengthMatches.map(\.getLengthOffset)
            )
        }

        // 2. Locate `IOHIDEvent::readBytes` -> `appendBytes`
        let readBytesMatches = try findReadBytesCandidates(in: image, layout: layout)
        guard readBytesMatches.count == 1, let rb = readBytesMatches.first else {
            if readBytesMatches.isEmpty {
                throw PatchfinderError.missingAnchor("IOHIDEvent::readBytes semantic pattern")
            }
            throw PatchfinderError.ambiguousCandidate(
                "IOHIDEvent::readBytes",
                offsets: readBytesMatches.map(\.readBytesOffset)
            )
        }

        // 3. Validate `appendBytes` internals (both stock and patched forms)
        let ab = try validateAppendBytes(
            at: rb.appendBytesOffset,
            in: image,
            layout: layout
        )

        // 4. Enforce all-stock or consistently all-patched state
        let caves: [UInt64?] = [
            gl.existingCave,
            rb.existingCave,
            ab.existingCaveFromSize,
            ab.existingCaveFromWrite,
            ab.existingCaveFromChild,
        ]
        let nonNilCaves = caves.compactMap { $0 }

        let resolvedCave: UInt64?
        if nonNilCaves.isEmpty && !gl.childHeaderPatched {
            resolvedCave = nil
        } else if nonNilCaves.count == 5 && gl.childHeaderPatched && Set(nonNilCaves).count == 1 {
            resolvedCave = nonNilCaves[0]
        } else {
            throw PatchfinderError.noCandidate(
                "IOHIDEvent hybrid patches are partially applied or inconsistent across sites"
            )
        }

        return HIDSites(
            getLengthOffset: gl.getLengthOffset,
            getLengthHelperOffset: gl.getLengthHelperOffset,
            getLengthNodeHookOffset: gl.nodeHookOffset,
            getLengthKeepChildHeaderOffset: gl.childHeaderSubOffset,
            readBytesOffset: rb.readBytesOffset,
            readBytesTailOffset: rb.tailBranchOffset,
            appendBytesOffset: rb.appendBytesOffset,
            appendComputeSizeOffset: ab.computeSizeOffset,
            appendWriteDataOffset: ab.writeDataOffset,
            appendChildCallOffset: ab.childCallOffset,
            memcpyOffset: ab.memcpyOffset,
            existingCave: resolvedCave
        )
    }

    private struct GetLengthMatch {
        let getLengthOffset: UInt64
        let getLengthHelperOffset: UInt64
        let nodeHookOffset: UInt64
        let childHeaderSubOffset: UInt64
        let childHeaderPatched: Bool
        let existingCave: UInt64?
    }

    private func findGetLengthCandidates(
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> [GetLengthMatch] {
        // Entry sequence of `IOHIDEvent::getLength`:
        //   bti c                     (optional)
        //   add  x1, x0, #0x4c        (0x9101_3001)
        //   str  wzr, [x0, #0x4c]     (0xB900_4C1F)
        //   b    getLengthHelper      (0x14......)
        let entryPattern = MaskedInstructionPattern(
            name: "IOHIDEvent::getLength",
            values: [ARM64.btiC, 0x9101_3001, 0xB900_4C1F, 0x1400_0000],
            masks: [0xFFFF_FFFF, 0xFFFF_FFFF, 0xFFFF_FFFF, 0xFC00_0000]
        )

        var matches: [GetLengthMatch] = []
        for range in layout.executableFileRanges where range.upperBound - range.lowerBound >= 16 {
            var cursor = (range.lowerBound + 3) & ~UInt64(3)
            while cursor + 16 <= range.upperBound {
                if try entryPattern.matches(in: image, at: cursor),
                   let helper = Self.decodeUnconditionalBranchTarget(
                       word: try image.readUInt32(at: cursor + 12),
                       at: cursor + 12,
                       layout: layout
                   ),
                   let verified = try validateGetLengthHelper(
                       getLengthOffset: cursor,
                       helperOffset: helper,
                       in: image,
                       layout: layout
                   )
                {
                    matches.append(verified)
                }
                cursor += 4
            }
        }
        return matches
    }

    private func validateGetLengthHelper(
        getLengthOffset: UInt64,
        helperOffset: UInt64,
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> GetLengthMatch? {
        guard (try? image.readUInt32(at: helperOffset)) == ARM64.pacibsp else {
            return nil
        }

        let funcEnd = ARM64.nextFunctionStart(after: helperOffset, in: image, layout: layout, limit: 0x300)
        guard funcEnd > helperOffset + 0x40 else { return nil }

        // Find `ldp x8, x0, [x0, #0x10]; ldr w8, [x8]; <nodeHook>`
        var nodeHookOffset: UInt64?
        var existingCave: UInt64?
        var cursor = helperOffset + 4
        while cursor + 12 <= funcEnd {
            let w0 = try image.readUInt32(at: cursor)
            let w1 = try image.readUInt32(at: cursor + 4)
            let w2 = try image.readUInt32(at: cursor + 8)
            if w0 == 0xA941_0008, w1 == 0xB940_0108 {
                if w2 == Self.addX20X8_1C {
                    nodeHookOffset = cursor + 8
                    existingCave = nil
                    break
                }
                if let blTarget = Self.decodeBranchLinkTarget(word: w2, at: cursor + 8, layout: layout) {
                    nodeHookOffset = cursor + 8
                    existingCave = blTarget
                    break
                }
            }
            cursor += 4
        }

        guard let foundNodeHook = nodeHookOffset else { return nil }

        // Find recursive child accumulation `bl <helper>; add x8, x20, x0; <sub/mov>`
        var childSubOffset: UInt64?
        var childPatched = false
        var loopCursor = foundNodeHook + 4
        while loopCursor + 12 <= funcEnd {
            let w0 = try image.readUInt32(at: loopCursor)
            let w1 = try image.readUInt32(at: loopCursor + 4)
            let w2 = try image.readUInt32(at: loopCursor + 8)
            if Self.decodeBranchLinkTarget(word: w0, at: loopCursor, layout: layout) == helperOffset,
               w1 == Self.addX8X20X0
            {
                if w2 == Self.subX20X8_1C {
                    childSubOffset = loopCursor + 8
                    childPatched = false
                    break
                }
                if w2 == Self.movX20X8 {
                    childSubOffset = loopCursor + 8
                    childPatched = true
                    break
                }
            }
            loopCursor += 4
        }

        guard let foundChildSub = childSubOffset else { return nil }

        // Confirm `cbz x19, +0x10; ldr w8, [x19]; add w8, w8, #1; str w8, [x19]` epilogue increment
        var hasEventCountInc = false
        var tailCursor = foundChildSub + 4
        while tailCursor + 16 <= funcEnd {
            let w0 = try image.readUInt32(at: tailCursor)
            let w1 = try image.readUInt32(at: tailCursor + 4)
            let w2 = try image.readUInt32(at: tailCursor + 8)
            let w3 = try image.readUInt32(at: tailCursor + 12)
            if (w0 & 0xFF00_001F) == (0xB400_0000 | 19),
               w1 == 0xB940_0268,
               w2 == 0x1100_0508,
               w3 == 0xB900_0268
            {
                hasEventCountInc = true
                break
            }
            tailCursor += 4
        }
        guard hasEventCountInc else { return nil }

        return GetLengthMatch(
            getLengthOffset: getLengthOffset,
            getLengthHelperOffset: helperOffset,
            nodeHookOffset: foundNodeHook,
            childHeaderSubOffset: foundChildSub,
            childHeaderPatched: childPatched,
            existingCave: existingCave
        )
    }

    private struct ReadBytesMatch {
        let readBytesOffset: UInt64
        let tailBranchOffset: UInt64
        let appendBytesOffset: UInt64
        let existingCave: UInt64?
    }

    private func findReadBytesCandidates(
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> [ReadBytesMatch] {
        // IOHIDEvent::readBytes(self, dst, cap):
        //   bti c
        //   subs x2, x2, #0x1c        (0xF100_7042)
        //   b.hs +0xc                 (0x5400_0062)
        //   mov  x0, #0               (0xD280_0000)
        //   ret                       (0xD65F_03C0)
        //   ldp  w8, w9, [x0, #0x48]  (0x2949_2408)
        //   str  w9, [x1, #0x18]      (0xB900_1829)
        //   ldp  x9, x10, [x0, #0x30] (0xA943_2809)
        //   stp  x9, x10, [x1]        (0xA900_2829)
        //   stp  w8, wzr, [x1, #0x10] (0x2902_7C28)
        //   add  x1, x1, #0x1c        (0x9100_7021)
        //   b    appendBytes_or_cave  (0x14......)
        let pattern = MaskedInstructionPattern(
            name: "IOHIDEvent::readBytes",
            values: [
                ARM64.btiC,
                0xF100_7042,
                0x5400_0062,
                0xD280_0000,
                ARM64.ret,
                0x2949_2408,
                0xB900_1829,
                0xA943_2809,
                0xA900_2829,
                0x2902_7C28,
                0x9100_7021,
                0x1400_0000,
            ],
            masks: [
                0xFFFF_FFFF,
                0xFFFF_FFFF,
                0xFFFF_FFFF,
                0xFFFF_FFFF,
                0xFFFF_FFFF,
                0xFFFF_FFFF,
                0xFFFF_FFFF,
                0xFFFF_FFFF,
                0xFFFF_FFFF,
                0xFFFF_FFFF,
                0xFFFF_FFFF,
                0xFC00_0000,
            ]
        )

        var matches: [ReadBytesMatch] = []
        for range in layout.executableFileRanges where range.upperBound - range.lowerBound >= 48 {
            var cursor = (range.lowerBound + 3) & ~UInt64(3)
            while cursor + 48 <= range.upperBound {
                if try pattern.matches(in: image, at: cursor) {
                    let tailOff = cursor + 44
                    let tailWord = try image.readUInt32(at: tailOff)
                    if let target = Self.decodeUnconditionalBranchTarget(
                        word: tailWord,
                        at: tailOff,
                        layout: layout
                    ) {
                        // Distinguish stock (`b appendBytes`) from patched (`b cave_readBytesRoot`).
                        // At `cave_readBytesRoot`, word0 is `mov w3, #0` (0x52800003) and word1 is `b appendBytes`.
                        if (try? image.readUInt32(at: target)) == ARM64.pacibsp {
                            matches.append(ReadBytesMatch(
                                readBytesOffset: cursor,
                                tailBranchOffset: tailOff,
                                appendBytesOffset: target,
                                existingCave: nil
                            ))
                        } else if (try? image.readUInt32(at: target)) == 0x5280_0003,
                                  let branchAfter = Self.decodeUnconditionalBranchTarget(
                                      word: try image.readUInt32(at: target + 4),
                                      at: target + 4,
                                      layout: layout
                                  ),
                                  (try? image.readUInt32(at: branchAfter)) == ARM64.pacibsp,
                                  target >= UInt64(ShimOffsets.readBytesRoot * 4)
                        {
                            let caveBase = target - UInt64(ShimOffsets.readBytesRoot * 4)
                            matches.append(ReadBytesMatch(
                                readBytesOffset: cursor,
                                tailBranchOffset: tailOff,
                                appendBytesOffset: branchAfter,
                                existingCave: caveBase
                            ))
                        }
                    }
                }
                cursor += 4
            }
        }
        return matches
    }

    private struct AppendBytesValidation {
        let computeSizeOffset: UInt64
        let writeDataOffset: UInt64
        let childCallOffset: UInt64
        let memcpyOffset: UInt64
        let existingCaveFromSize: UInt64?
        let existingCaveFromWrite: UInt64?
        let existingCaveFromChild: UInt64?
    }

    private func validateAppendBytes(
        at appendBytesOffset: UInt64,
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> AppendBytesValidation {
        guard (try? image.readUInt32(at: appendBytesOffset)) == ARM64.pacibsp else {
            throw PatchfinderError.noCandidate("appendBytes missing pacibsp at \(appendBytesOffset.hex)")
        }

        let funcEnd = ARM64.nextFunctionStart(after: appendBytesOffset, in: image, layout: layout, limit: 0x200)

        // Locate:
        //   mov x21, x1; ldr x1, [x0, #0x10]; <sizeHook>; cmp x19, x2
        var computeSizeOffset: UInt64?
        var existingCaveFromSize: UInt64?
        var cursor = appendBytesOffset + 4
        while cursor + 16 <= funcEnd {
            let w0 = try image.readUInt32(at: cursor)
            let w1 = try image.readUInt32(at: cursor + 4)
            let w2 = try image.readUInt32(at: cursor + 8)
            let w3 = try image.readUInt32(at: cursor + 12)
            if w0 == Self.movX21X1, w1 == Self.ldrX1X0_10, w3 == Self.cmpX19X2 {
                if w2 == Self.ldrW19X1 {
                    computeSizeOffset = cursor + 8
                    existingCaveFromSize = nil
                    break
                }
                if let target = Self.decodeBranchLinkTarget(word: w2, at: cursor + 8, layout: layout),
                   target >= UInt64(ShimOffsets.computeOutSize * 4)
                {
                    computeSizeOffset = cursor + 8
                    existingCaveFromSize = target - UInt64(ShimOffsets.computeOutSize * 4)
                    break
                }
            }
            cursor += 4
        }

        guard let foundComputeSize = computeSizeOffset else {
            throw PatchfinderError.missingAnchor("IOHIDEvent::appendBytes size load pattern")
        }

        // Locate:
        //   mov x20, x2; mov x22, x0; mov x0, x21; mov x2, x19; bl <memcpy_or_cave>
        var writeDataOffset: UInt64?
        var memcpyOffset: UInt64?
        var existingCaveFromWrite: UInt64?
        var writeCursor = foundComputeSize + 4
        while writeCursor + 20 <= funcEnd {
            let w0 = try image.readUInt32(at: writeCursor)
            let w1 = try image.readUInt32(at: writeCursor + 4)
            let w2 = try image.readUInt32(at: writeCursor + 8)
            let w3 = try image.readUInt32(at: writeCursor + 12)
            let w4 = try image.readUInt32(at: writeCursor + 16)
            if w0 == Self.movX20X2,
               w1 == Self.movX22X0,
               w2 == Self.movX0X21,
               w3 == Self.movX2X19,
               let target = Self.decodeBranchLinkTarget(word: w4, at: writeCursor + 16, layout: layout)
            {
                writeDataOffset = writeCursor + 16
                // Check if patched: cave word at `ShimOffsets.writeEventData` begins with `ldp w8, w9, [x1]` (0x2940_2428)
                if (try? image.readUInt32(at: target)) == 0x2940_2428,
                   target >= UInt64(ShimOffsets.writeEventData * 4)
                {
                    let caveBase = target - UInt64(ShimOffsets.writeEventData * 4)
                    existingCaveFromWrite = caveBase
                    let memcpyBranchOff = caveBase + UInt64(ShimOffsets.stockMemcpyTailBranch * 4)
                    guard let recoveredMemcpy = Self.decodeUnconditionalBranchTarget(
                        word: try image.readUInt32(at: memcpyBranchOff),
                        at: memcpyBranchOff,
                        layout: layout
                    ) else {
                        throw PatchfinderError.noCandidate(
                            "IOHIDEvent::appendBytes existing shim missing _memcpy branch target"
                        )
                    }
                    memcpyOffset = recoveredMemcpy
                } else {
                    existingCaveFromWrite = nil
                    memcpyOffset = target
                }
                break
            }
            writeCursor += 4
        }

        guard let foundWriteData = writeDataOffset, let foundMemcpy = memcpyOffset else {
            throw PatchfinderError.missingAnchor("IOHIDEvent::appendBytes memcpy call pattern")
        }

        // Locate child call:
        //   add x1, x21, x19; sub x2, x20, x19; bl <appendBytes_or_cave>; add x19, x0, x19
        var childCallOffset: UInt64?
        var existingCaveFromChild: UInt64?
        var childCursor = foundWriteData + 4
        while childCursor + 16 <= funcEnd {
            let w0 = try image.readUInt32(at: childCursor)
            let w1 = try image.readUInt32(at: childCursor + 4)
            let w2 = try image.readUInt32(at: childCursor + 8)
            let w3 = try image.readUInt32(at: childCursor + 12)
            if w0 == Self.addX1X21X19,
               w1 == Self.subX2X20X19,
               w3 == Self.addX19X0X19,
               let target = Self.decodeBranchLinkTarget(word: w2, at: childCursor + 8, layout: layout)
            {
                childCallOffset = childCursor + 8
                if target == appendBytesOffset {
                    existingCaveFromChild = nil
                } else if target >= UInt64(ShimOffsets.appendChildWithHeader * 4) {
                    existingCaveFromChild = target - UInt64(ShimOffsets.appendChildWithHeader * 4)
                } else {
                    throw PatchfinderError.noCandidate(
                        "IOHIDEvent::appendBytes child call target invalid: \(target.hex)"
                    )
                }
                break
            }
            childCursor += 4
        }

        guard let foundChildCall = childCallOffset else {
            throw PatchfinderError.missingAnchor("IOHIDEvent::appendBytes recursive child loop pattern")
        }

        return AppendBytesValidation(
            computeSizeOffset: foundComputeSize,
            writeDataOffset: foundWriteData,
            childCallOffset: foundChildCall,
            memcpyOffset: foundMemcpy,
            existingCaveFromSize: existingCaveFromSize,
            existingCaveFromWrite: existingCaveFromWrite,
            existingCaveFromChild: existingCaveFromChild
        )
    }

    // MARK: - Cave Selection

    private func resolvePaddingCave(
        site: HIDSites,
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> UInt64 {
        let searchRanges = try normalKernelExecutableRanges(in: image, layout: layout)
        let minimumWords = Self.headSlackWords + Self.shimWordCount + Self.tailReserveWords

        var candidates: [(offset: UInt64, words: UInt64)] = []
        for range in searchRanges {
            var cursor = (range.lowerBound + 3) & ~UInt64(3)
            while cursor + 4 <= range.upperBound {
                if try image.readUInt32(at: cursor) == 0 {
                    let runStart = cursor
                    var words: UInt64 = 0
                    while cursor + 4 <= range.upperBound,
                          try image.readUInt32(at: cursor) == 0
                    {
                        words += 1
                        cursor += 4
                    }
                    if words >= minimumWords {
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
            if (try? buildShim(site: site, cave: cave, layout: layout)) != nil,
               (try? Self.encodeDirectBranch(
                   from: site.getLengthNodeHookOffset,
                   to: cave + UInt64(ShimOffsets.getLengthNode * 4),
                   link: true,
                   layout: layout,
                   description: "getLengthNode reachability"
               )) != nil,
               (try? Self.encodeDirectBranch(
                   from: site.readBytesTailOffset,
                   to: cave + UInt64(ShimOffsets.readBytesRoot * 4),
                   link: false,
                   layout: layout,
                   description: "readBytesRoot reachability"
               )) != nil,
               (try? Self.encodeDirectBranch(
                   from: site.appendComputeSizeOffset,
                   to: cave + UInt64(ShimOffsets.computeOutSize * 4),
                   link: true,
                   layout: layout,
                   description: "computeOutSize reachability"
               )) != nil,
               (try? Self.encodeDirectBranch(
                   from: site.appendWriteDataOffset,
                   to: cave + UInt64(ShimOffsets.writeEventData * 4),
                   link: true,
                   layout: layout,
                   description: "writeEventData reachability"
               )) != nil,
               (try? Self.encodeDirectBranch(
                   from: site.appendChildCallOffset,
                   to: cave + UInt64(ShimOffsets.appendChildWithHeader * 4),
                   link: true,
                   layout: layout,
                   description: "appendChildWithHeader reachability"
               )) != nil
            {
                return cave
            }
        }

        throw PatchfinderError.noCandidate("reachable padding cave for hybrid IOHIDEvent shim")
    }

    private func normalKernelExecutableRanges(
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> [Range<UInt64>] {
        let commandCount = try image.readUInt32(at: 16)
        var commandOffset: UInt64 = 32
        var filesetKernelOffset: UInt64?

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
                    if entryName == "com.apple.kernel" {
                        filesetKernelOffset = fileOffset
                        break
                    }
                }
            }
            commandOffset += cmdSize
        }

        guard let kernelHeader = filesetKernelOffset else {
            return layout.executableFileRanges
        }

        let innerCommands = try image.readUInt32(at: kernelHeader + 16)
        var innerOffset = kernelHeader + 32
        var ranges: [Range<UInt64>] = []
        for _ in 0..<innerCommands {
            let cmd = try image.readUInt32(at: innerOffset)
            let cmdSize = UInt64(try image.readUInt32(at: innerOffset + 4))
            guard cmdSize >= 8 else { break }
            if cmd == 0x19 { // LC_SEGMENT_64
                let rawName = try image.bytes(at: innerOffset + 8, count: 16)
                let segName = String(decoding: rawName.prefix { $0 != 0 }, as: UTF8.self)
                let fileOff = try image.readUInt64(at: innerOffset + 40)
                let fileSize = try image.readUInt64(at: innerOffset + 48)
                if segName == "__TEXT_EXEC", fileSize > 0, fileOff + fileSize <= image.count {
                    ranges.append(fileOff..<(fileOff + fileSize))
                }
            }
            innerOffset += cmdSize
        }
        return ranges.isEmpty ? layout.executableFileRanges : ranges
    }

    // MARK: - ARM64 Shim Assembly

    private enum ShimOffsets {
        static let getLengthNode = 0
        static let readBytesRoot = 27
        static let computeOutSize = 29
        static let appendChildWithHeader = 55
        static let writeEventData = 75
        static let stockMemcpyTailBranch = 104
    }

    private func buildShim(
        site: HIDSites,
        cave: UInt64,
        layout: MachOLayout
    ) throws -> [UInt32] {
        var words: [UInt32] = []
        words.reserveCapacity(Int(Self.shimWordCount))

        // Indices of internal branch placeholders fixed up at end
        var labels: [String: Int] = [:]
        var fixups: [(index: Int, label: String, kind: BranchKind)] = []

        enum BranchKind {
            case uncond(link: Bool)
            case cond(UInt32) // EQ=0, NE=1, HS=2, LS=9
            case cbz(reg: UInt32, nz: Bool, is64: Bool)
        }

        func mark(_ name: String) {
            labels[name] = words.count
        }
        func emit(_ word: UInt32) {
            words.append(word)
        }
        func branch(_ label: String, kind: BranchKind) {
            fixups.append((words.count, label, kind))
            words.append(0)
        }
        func emitExternalBranch(to targetOffset: UInt64, link: Bool, desc: String) throws {
            let srcOff = cave + UInt64(words.count * 4)
            let insn = try Self.encodeDirectBranch(
                from: srcOff,
                to: targetOffset,
                link: link,
                layout: layout,
                description: desc
            )
            words.append(insn)
        }

        // ------------------------------------------------------------------
        // 1. cave_getLengthNode (word 0)
        // Inputs: x0 = _children (preserved!), w8 = _data->size, x21 = self
        // Output: x20 = expandedSize + 0x1c. Scratch: x9, x10.
        // ------------------------------------------------------------------
        mark("getLengthNode")
        precondition(words.count == ShimOffsets.getLengthNode)
        emit(0x9100_7114) // add  x20, x8, #0x1c
        emit(0xF940_0AA9) // ldr  x9, [x21, #0x10]
        emit(0xB940_052A) // ldr  w10, [x9, #0x4]
        emit(0x7100_2D5F) // cmp  w10, #11           (Digitizer)
        branch("gl_17", kind: .cond(1))
        emit(0x7101_A11F) // cmp  w8, #0x68
        branch("gl_ret", kind: .cond(1))
        emit(0x9100_E294) // add  x20, x20, #0x38    (+56 -> 0xa0)
        emit(0xD65F_03C0) // ret
        mark("gl_17")
        emit(0x7100_455F) // cmp  w10, #17           (Pointer)
        branch("gl_4", kind: .cond(1))
        emit(0x7100_811F) // cmp  w8, #0x20
        branch("gl_ret", kind: .cond(1))
        emit(0x9100_4294) // add  x20, x20, #0x10    (+16 -> 0x30)
        emit(0xD65F_03C0) // ret
        mark("gl_4")
        emit(0x7100_115F) // cmp  w10, #4            (Translation)
        branch("gl_37", kind: .cond(1))
        emit(0x7100_711F) // cmp  w8, #0x1c
        branch("gl_ret", kind: .cond(1))
        emit(0x9100_3294) // add  x20, x20, #0xc     (+12 -> 0x28)
        emit(0xD65F_03C0) // ret
        mark("gl_37")
        emit(0x7100_955F) // cmp  w10, #37           (Collection)
        branch("gl_ret", kind: .cond(1))
        emit(0x7100_411F) // cmp  w8, #0x10
        branch("gl_ret", kind: .cond(1))
        emit(0x9100_2294) // add  x20, x20, #0x8     (+8 -> 0x18)
        mark("gl_ret")
        emit(0xD65F_03C0) // ret

        // ------------------------------------------------------------------
        // 2. cave_readBytesRoot (word 27)
        // Sets w3 = 0 (curDepth for root) and tail-branches to appendBytes.
        // ------------------------------------------------------------------
        mark("readBytesRoot")
        precondition(words.count == ShimOffsets.readBytesRoot)
        emit(0x5280_0003) // mov  w3, #0
        try emitExternalBranch(to: site.appendBytesOffset, link: false, desc: "readBytesRoot -> appendBytes")

        // ------------------------------------------------------------------
        // 3. cave_computeOutSize (word 29)
        // Inputs: x1 = _data (preserved!). Output: w19 = expandedSize. Scratch: x8.
        // ------------------------------------------------------------------
        mark("computeOutSize")
        precondition(words.count == ShimOffsets.computeOutSize)
        emit(0xB940_0033) // ldr  w19, [x1]
        emit(0xB940_0428) // ldr  w8, [x1, #0x4]
        emit(0x7100_2D1F) // cmp  w8, #11
        branch("cs_17", kind: .cond(1))
        emit(0x7101_A27F) // cmp  w19, #0x68
        branch("cs_ret", kind: .cond(1))
        emit(0x5280_1413) // mov  w19, #0xa0
        emit(0xD65F_03C0) // ret
        mark("cs_17")
        emit(0x7100_451F) // cmp  w8, #17
        branch("cs_4", kind: .cond(1))
        emit(0x7100_827F) // cmp  w19, #0x20
        branch("cs_ret", kind: .cond(1))
        emit(0x5280_0613) // mov  w19, #0x30
        emit(0xD65F_03C0) // ret
        mark("cs_4")
        emit(0x7100_111F) // cmp  w8, #4
        branch("cs_37", kind: .cond(1))
        emit(0x7100_727F) // cmp  w19, #0x1c
        branch("cs_ret", kind: .cond(1))
        emit(0x5280_0513) // mov  w19, #0x28
        emit(0xD65F_03C0) // ret
        mark("cs_37")
        emit(0x7100_951F) // cmp  w8, #37
        branch("cs_ret", kind: .cond(1))
        emit(0x7100_427F) // cmp  w19, #0x10
        branch("cs_ret", kind: .cond(1))
        emit(0x5280_0313) // mov  w19, #0x18
        mark("cs_ret")
        emit(0xD65F_03C0) // ret

        // ------------------------------------------------------------------
        // 4. cave_appendChildWithHeader (word 55)
        // Inputs: x0 = child, x1 = child_dst, x2 = child_cap, x21 = parent_data_dst
        // Writes 28-byte child queue header, sets w3 = min(255, parentDepth + 1),
        // calls appendBytes(child, child_dst+28, child_cap-28, w3), returns
        // (ret == 0 ? 0 : ret + 28).
        // ------------------------------------------------------------------
        mark("appendChildWithHeader")
        precondition(words.count == ShimOffsets.appendChildWithHeader)
        emit(0xF100_7042) // subs x2, x2, #0x1c
        branch("ac_ok", kind: .cond(2)) // b.hs
        emit(0xD280_0000) // mov  x0, #0
        emit(0xD65F_03C0) // ret
        mark("ac_ok")
        emit(0x2949_2408) // ldp  w8, w9, [x0, #0x48]
        emit(0xB900_1829) // str  w9, [x1, #0x18]
        emit(0xA943_2809) // ldp  x9, x10, [x0, #0x30]
        emit(0xA900_2829) // stp  x9, x10, [x1]
        emit(0x2902_7C28) // stp  w8, wzr, [x1, #0x10]
        emit(0x9100_7021) // add  x1, x1, #0x1c
        emit(0x3940_32A8) // ldrb w8, [x21, #0xc]
        emit(0x7103_FD1F) // cmp  w8, #0xff
        emit(0x1100_0503) // add  w3, w8, #0x1
        emit(0x1A83_2103) // csel w3, w8, w3, hs
        emit(0xA9BF_7BF3) // stp  x19, x30, [sp, #-0x10]!
        try emitExternalBranch(to: site.appendBytesOffset, link: true, desc: "appendChild -> appendBytes")
        emit(0xA8C1_7BF3) // ldp  x19, x30, [sp], #0x10
        branch("ac_ret", kind: .cbz(reg: 0, nz: false, is64: true))
        emit(0x9100_7000) // add  x0, x0, #0x1c
        mark("ac_ret")
        emit(0xD65F_03C0) // ret

        // ------------------------------------------------------------------
        // 5. cave_writeEventData (word 75)
        // Inputs: x0 = dst (== x21), x1 = src, x2 = outLen, w3 = curDepth
        // Translates Types 4/11/17/37 into dst without mutating src, or invokes
        // stock _memcpy for all other types, then sets dst[0xc] = curDepth if > 0.
        // ------------------------------------------------------------------
        mark("writeEventData")
        precondition(words.count == ShimOffsets.writeEventData)
        emit(0x2940_2428) // ldp  w8, w9, [x1]
        emit(0x7100_2D3F) // cmp  w9, #11
        branch("we_17", kind: .cond(1))
        emit(0x7101_A11F) // cmp  w8, #0x68
        branch("translate_xyz", kind: .cond(0))
        branch("stock_memcpy", kind: .uncond(link: false))
        mark("we_17")
        emit(0x7100_453F) // cmp  w9, #17
        branch("we_4", kind: .cond(1))
        emit(0x7100_811F) // cmp  w8, #0x20
        branch("translate_xyz", kind: .cond(0))
        branch("stock_memcpy", kind: .uncond(link: false))
        mark("we_4")
        emit(0x7100_113F) // cmp  w9, #4
        branch("we_37", kind: .cond(1))
        emit(0x7100_711F) // cmp  w8, #0x1c
        branch("translate_xyz", kind: .cond(0))
        branch("stock_memcpy", kind: .uncond(link: false))
        mark("we_37")
        emit(0x7100_953F) // cmp  w9, #37
        branch("stock_memcpy", kind: .cond(1))
        emit(0x7100_411F) // cmp  w8, #0x10
        branch("stock_memcpy", kind: .cond(1))
        // Type 37 (Collection): 0x10 -> 0x18 (8 trailing zero bytes)
        emit(0x5280_0308) // mov  w8, #0x18
        emit(0xB900_0008) // str  w8, [x0]
        emit(0xB940_0429) // ldr  w9, [x1, #0x4]
        emit(0xF940_042A) // ldr  x10, [x1, #0x8]
        emit(0xB900_0409) // str  w9, [x0, #0x4]
        emit(0xF900_040A) // str  x10, [x0, #0x8]
        emit(0xF900_081F) // str  xzr, [x0, #0x10]
        branch("write_depth", kind: .uncond(link: false))

        mark("stock_memcpy")
        branch("sm_child", kind: .cbz(reg: 3, nz: true, is64: false))
        precondition(words.count == ShimOffsets.stockMemcpyTailBranch)
        try emitExternalBranch(to: site.memcpyOffset, link: false, desc: "stock_memcpy root -> memcpy")
        mark("sm_child")
        emit(0xA9BF_7BE3) // stp  x3, x30, [sp, #-0x10]!
        try emitExternalBranch(to: site.memcpyOffset, link: true, desc: "stock_memcpy child -> memcpy")
        emit(0xA8C1_7BE3) // ldp  x3, x30, [sp], #0x10

        mark("write_depth")
        branch("wd_ret", kind: .cbz(reg: 3, nz: false, is64: false))
        emit(0x3900_32A3) // strb w3, [x21, #0xc]
        mark("wd_ret")
        emit(0xD65F_03C0) // ret

        // Common Q16.16 -> IEEE-754 double translation for Types 4, 17, 11
        mark("translate_xyz")
        emit(0x6DBE_07E0) // stp  d0, d1, [sp, #-0x20]!
        emit(0xA901_7BE3) // stp  x3, x30, [sp, #0x10]
        emit(0xB900_0002) // str  w2, [x0]
        emit(0xB940_0429) // ldr  w9, [x1, #0x4]
        emit(0xF940_042A) // ldr  x10, [x1, #0x8]
        emit(0xB900_0409) // str  w9, [x0, #0x4]
        emit(0xF900_040A) // str  x10, [x0, #0x8]
        emit(0x9100_402D) // add  x13, x1, #0x10
        emit(0x9100_400E) // add  x14, x0, #0x10
        emit(0x5280_006F) // mov  w15, #3
        branch("q16_loop", kind: .uncond(link: true))
        emit(0x7100_113F) // cmp  w9, #4
        branch("tr_done", kind: .cond(0))
        emit(0x7100_453F) // cmp  w9, #17
        branch("tr_11", kind: .cond(1))
        // Type 17 (Pointer): buttonMask @ src+0x1c -> dst+0x28 + 4-byte zero pad
        emit(0xB940_01AA) // ldr  w10, [x13]
        emit(0x2900_7DCA) // stp  w10, wzr, [x14]
        branch("tr_done", kind: .uncond(link: false))

        // Type 11 (Digitizer): 24B raw (+0x1c..+0x33 -> +0x28..+0x3f), 3x pressure/aux/twist,
        // orientationType (+0x40 -> +0x58), 0/2/6 orientation Q16 fields, 12B tail (+0x5c..+0x67 -> +0x90..+0x9b).
        mark("tr_11")
        emit(0xA940_29A9) // ldp  x9, x10, [x13]
        emit(0xF940_09AB) // ldr  x11, [x13, #0x10]
        emit(0xA900_29C9) // stp  x9, x10, [x14]
        emit(0xF900_09CB) // str  x11, [x14, #0x10]
        emit(0x9100_61AD) // add  x13, x13, #0x18
        emit(0x9100_61CE) // add  x14, x14, #0x18
        emit(0x5280_006F) // mov  w15, #3
        branch("q16_loop", kind: .uncond(link: true))
        emit(0xB840_45A9) // ldr  w9, [x13], #4
        emit(0x2900_7DC9) // stp  w9, wzr, [x14]
        emit(0x9100_21CE) // add  x14, x14, #0x8
        emit(0xA900_7DDF) // stp  xzr, xzr, [x14]
        emit(0xA901_7DDF) // stp  xzr, xzr, [x14, #0x10]
        emit(0xA902_7DDF) // stp  xzr, xzr, [x14, #0x20]
        emit(0x5100_052A) // sub  w10, w9, #1
        emit(0x7100_095F) // cmp  w10, #2
        branch("tr_11_6", kind: .cond(9)) // b.ls -> orientationType in {1, 2, 3}
        branch("tr_11_tail", kind: .cbz(reg: 9, nz: true, is64: false))
        emit(0x5280_004F) // mov  w15, #2
        branch("tr_11_conv", kind: .uncond(link: false))
        mark("tr_11_6")
        emit(0x5280_00CF) // mov  w15, #6
        mark("tr_11_conv")
        branch("q16_loop", kind: .uncond(link: true))
        mark("tr_11_tail")
        emit(0xF845_C029) // ldur x9, [x1, #0x5c]
        emit(0xB940_642A) // ldr  w10, [x1, #0x64]
        emit(0xF900_4809) // str  x9, [x0, #0x90]
        emit(0x2913_7C0A) // stp  w10, wzr, [x0, #0x98]

        mark("tr_done")
        emit(0xA941_7BE3) // ldp  x3, x30, [sp, #0x10]
        emit(0x6CC2_07E0) // ldp  d0, d1, [sp], #0x20
        branch("write_depth", kind: .uncond(link: false))

        // q16_loop(x13 = src, x14 = dst, w15 = count)
        mark("q16_loop")
        emit(0xB840_45AA) // ldr   w10, [x13], #4
        emit(0x1E42_C140) // scvtf d0, w10, #16
        emit(0x52B0_000B) // mov   w11, #-0x80000000
        emit(0x6B0B_015F) // cmp   w10, w11
        branch("q16_st", kind: .cond(1))
        emit(0xD2EF_FF0C) // mov   x12, #0x7ff8000000000000
        emit(0x9E67_0180) // fmov  d0, x12
        mark("q16_st")
        emit(0xFC00_85C0) // str   d0, [x14], #8
        emit(0x7100_05EF) // subs  w15, w15, #1
        branch("q16_loop", kind: .cond(1))
        emit(0xD65F_03C0) // ret

        precondition(UInt64(words.count) == Self.shimWordCount)

        for fixup in fixups {
            guard let targetIdx = labels[fixup.label] else {
                preconditionFailure("Unknown internal shim label \(fixup.label)")
            }
            let delta = Int64(targetIdx - fixup.index)
            switch fixup.kind {
            case let .uncond(link):
                let opcode: UInt32 = link ? 0x9400_0000 : 0x1400_0000
                words[fixup.index] = opcode | (UInt32(bitPattern: Int32(delta)) & 0x03FF_FFFF)
            case let .cond(cond):
                words[fixup.index] = 0x5400_0000 | ((UInt32(bitPattern: Int32(delta)) & 0x7_FFFF) << 5) | cond
            case let .cbz(reg, nz, is64):
                let sf: UInt32 = is64 ? 0x8000_0000 : 0
                let op: UInt32 = nz ? 0x3500_0000 : 0x3400_0000
                words[fixup.index] = sf | op | ((UInt32(bitPattern: Int32(delta)) & 0x7_FFFF) << 5) | (reg & 0x1F)
            }
        }

        return words
    }

    // MARK: - ARM64 Encoding / Decoding

    private static func encodeDirectBranch(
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
        guard let encoded = ARM64.encodeDirectBranch(
            link: link,
            instructionOffset: srcVM,
            target: dstVM
        ) else {
            throw PatchfinderError.invalidFixture("\(description): branch target out of ±128 MiB range")
        }
        return encoded
    }

    private static func decodeUnconditionalBranchTarget(
        word: UInt32,
        at offset: UInt64,
        layout: MachOLayout
    ) -> UInt64? {
        guard (word & 0xFC00_0000) == 0x1400_0000,
              let srcVM = layout.virtualAddress(forFileOffset: offset),
              let dstVM = ARM64.directBranchTarget(instruction: word, at: srcVM)
        else {
            return nil
        }
        return layout.fileOffset(forVirtualAddress: dstVM)
    }

    private static func decodeBranchLinkTarget(
        word: UInt32,
        at offset: UInt64,
        layout: MachOLayout
    ) -> UInt64? {
        guard let srcVM = layout.virtualAddress(forFileOffset: offset),
              let dstVM = ARM64.branchLinkTarget(instruction: word, at: srcVM)
        else {
            return nil
        }
        return layout.fileOffset(forVirtualAddress: dstVM)
    }
}
