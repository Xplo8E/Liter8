import Foundation

/// Bridges `22H390` `AppleSPU` wake-gesture (`usagePage = 0xff0c`, `usage = 3`,
/// report type `6`) HID reports to the `24B156` `CoreMotion` wire format and
/// enforces the `24B156` `CMWakeGestureManager` enum bounds before userland
/// receives the event (`boot-hybrid-sep`).
///
/// ## Proven `22H390` vs `24B156` Binary Evidence
/// - **`22H390` AOP firmware (`aopfw-iphone11aop.RELEASE.im4p`, `0x104e3c0..0x104e4a0`):**
///   Sends `type 6` Lift-To-Wake (`LTW`) reports on the `gesture` HID interface
///   (`usagePage = 0xff0c`, `usage = 3`) with length **`24` (`0x18`) bytes**:
///   - `0x00`: `type = 6`
///   - `0x01`: `notification`
///   - `0x02`: `startPose`
///   - `0x03`: `viewPose` (`endPose`)
///   - `0x04`: `runMode` (`mode`)
///   - `0x05`: `hostPowerState` (`HostAwake`)
///   - `0x06`: `inferredOrientation` (`Inferred`)
///   - `0x07`: `isSuppressionActive` (`0`)
///   - `0x08..0x0f`: `timestamp1` (`uint64_t`)
///   - `0x10..0x17`: `timestamp2` (`uint64_t`)
/// - **`24B156` AOP firmware (`aopfw-iphone12aop.RELEASE.im4p`, `0x10514b8..0x10515b8`)
///   and `24B156` `CoreMotion` (`CLGestureService::onGestureServiceIohidEvent`,
///   `0x1a877f4c0`, size table `0x1a8b359c0`, parser `0x1a88fb2e8`):**
///   Expects `type 6` reports with length **`26` (`0x1a`) bytes**, inserting two
///   1-byte fields at offsets `0x07` (`config`) and `0x08` (`propertyC`), shifting
///   `isSuppressionActive` to `0x09` and the two timestamps to `0x0a..0x19`.
///   When a 24-byte `22H390` report arrives, `0x1a88fb2e8` rejects `24 != 26` with
///   `buf[0] = 0xff`, and `CLGestureService` (`0x1a877f940`) synthesizes a fallback
///   type-6 header covering only bytes `0..6`, leaving stack bytes `buf[7]`
///   (`config`) and `buf[8]` (`propertyC`) uninitialized. `onWakeUpdated:` copies
///   `buf[0..25]` after an 8-byte C++ vtable pointer (`obj[0x08..0x21]`), passing
///   `obj[0x0f]` (`buf[7]`) to `+[CMWakeGestureManager toConfig:]` (asserts if `5`)
///   and `obj[0x10]` (`buf[8]`) to `+[CMWakeGestureManager toPropertyC:]` (asserts
///   if `>= 12`, `CMWakeGesturePhone.mm:591`), aborting pre-tweak `SpringBoard`
///   (`pid 36`) and `audiomxd` (`pid 147`).
/// - **`22H390` `AppleSPU` (`com.apple.driver.AppleSPU`):**
///   `AppleSPUHIDDriver::start` sets `[this + 0x113] = 1` for all `usagePage == 0xff0c`
///   services. `AppleSPUHIDDriver::handleInterruptReport` (`0xfffffff009437f10`)
///   tail-branches to `dispatchVendorDefinedEvent` (`0xfffffff00945e95c`), which
///   calls `IOHIDEvent::vendorDefinedEvent(ts, usagePage, usage, 0, data, len, 0)`
///   at `0xfffffff00945ea10`.
///
/// ## Semantic Resolution Strategy (Zero Hardcoded Offsets)
/// 1. Scan `executableFileRanges` for the unique `AppleSPUHIDDriver`
///    `vendorDefinedEvent` dispatch setup:
///    `ldrb w8, [x19, #0x113]; cmp w8, #1; b.ne epilogue; mov x5, x0;`
///    `ldr w1, [x19, #0x100]; ldr w2, [x19, #0x104]; mov x0, x20; mov w3, #0;`
///    `mov x4, x21; mov w6, #0; bl <target>; cbz x0, epilogue; mov x20, x0`.
/// 2. Semantically verify `<target>` (clean) or the cave's `b`/`bl` targets
///    (patched) identify `IOHIDEvent::vendorDefinedEvent` (`pacibsp` entry plus
///    `strh w25, [x8, #0x10]; strh w24, [x8, #0x12]; stp w22, w21, [x8, #0x14]`,
///    which remains untouched even when `KernelHybridDevMotionResolver` is applied).
/// 3. Place a 63-word shim strictly inside `com.apple.kernel.__TEXT_EXEC,__text`
///    (`headSlackWords = 320`, `tailReserveWords = 2900`, occupying `[320..383)`,
///    disjoint from `IOMFB` `[256..275)` and `HIDEvent` `[512..681)`) and emit
///    1 inline `bl` replacement (64 records total).
/// 4. Enforce all-clean or all-patched state consistency; fail closed on missing,
///    ambiguous, mixed, or corrupted states or insufficient cave space.
public struct KernelHybridWakeGestureResolver: Sendable {
    public static let name = "kernel-hybrid-wake-gesture"

    /// Strictly disjoint slot in `com.apple.kernel.__TEXT_EXEC,__text` zero run:
    /// past `KernelHybridIOMFBResolver` (`headSlack = 256`, 19 words -> `[256..275)`)
    /// and ahead of `KernelHybridHIDEventResolver` (`headSlack = 512`, `[512..681)`).
    static let headSlackWords: UInt64 = 320
    static let tailReserveWords: UInt64 = 2900
    static let shimWordCount: UInt64 = 63

    // Exact instruction words in `AppleSPUHIDDriver::dispatchVendorDefinedEvent` (`22H390`).
    private static let ldrbW8X19_0x113: UInt32 = 0x3944_4E68  // ldrb w8, [x19, #0x113]
    private static let cmpW8_1: UInt32 = 0x7100_051F          // cmp  w8, #1
    private static let movX5X0: UInt32 = 0xAA00_03E5          // mov  x5, x0
    private static let ldrW1X19_0x100: UInt32 = 0xB941_0261   // ldr  w1, [x19, #0x100]
    private static let ldrW2X19_0x104: UInt32 = 0xB941_0662   // ldr  w2, [x19, #0x104]
    private static let movX0X20: UInt32 = 0xAA14_03E0         // mov  x0, x20
    private static let movW3_0: UInt32 = 0x5280_0003          // mov  w3, #0
    private static let movX4X21: UInt32 = 0xAA15_03E4         // mov  x4, x21
    private static let movW6_0: UInt32 = 0x5280_0006          // mov  w6, #0
    private static let movX20X0: UInt32 = 0xAA00_03F4         // mov  x20, x0

    // `IOHIDEvent::vendorDefinedEvent` semantic body signature (untouched by DevMotion).
    private static let strhW25X8_0x10: UInt32 = 0x7900_2119   // strh w25, [x8, #0x10]
    private static let strhW24X8_0x12: UInt32 = 0x7900_2518   // strh w24, [x8, #0x12]
    private static let stpW22W21X8_0x14: UInt32 = 0x2902_D516 // stp  w22, w21, [x8, #0x14]

    // Fixed shim instruction encodings (every word documented in `buildShim`).
    private static let andW8W1_0xFFFF: UInt32 = 0x1200_3C28   // and  w8, w1, #0xffff
    private static let movW9_0xFF0C: UInt32 = 0x529F_E189     // mov  w9, #0xff0c
    private static let cmpW8W9: UInt32 = 0x6B09_011F          // cmp  w8, w9
    private static let andW8W2_0xFFFF: UInt32 = 0x1200_3C48   // and  w8, w2, #0xffff
    private static let cmpW8_3: UInt32 = 0x7100_0D1F          // cmp  w8, #3
    private static let cmpX5_0x18: UInt32 = 0xF100_60BF       // cmp  x5, #0x18 (24)
    private static let cmpX5_0x1A: UInt32 = 0xF100_68BF       // cmp  x5, #0x1a (26)
    private static let ldrbW8X4: UInt32 = 0x3940_0088         // ldrb w8, [x4]
    private static let cmpW8_6: UInt32 = 0x7100_191F          // cmp  w8, #6
    private static let stpX29X30PreIdx30: UInt32 = 0xA9BD_7BFD // stp x29, x30, [sp, #-0x30]!
    private static let ldrW8X4: UInt32 = 0xB940_0088          // ldr  w8, [x4]
    private static let strW8SP_0x10: UInt32 = 0xB900_13E8     // str  w8, [sp, #0x10]
    private static let ldrhW8X4_4: UInt32 = 0x7940_0888       // ldrh w8, [x4, #4]
    private static let strhW8SP_0x14: UInt32 = 0x7900_2BE8    // strh w8, [sp, #0x14]
    private static let ldrbW8X4_6: UInt32 = 0x3940_1888       // ldrb w8, [x4, #6]
    private static let strbW8SP_0x16: UInt32 = 0x3900_5BE8    // strb w8, [sp, #0x16]
    private static let strbWzrSP_0x17: UInt32 = 0x3900_5FFF   // strb wzr, [sp, #0x17]
    private static let strbWzrSP_0x18: UInt32 = 0x3900_63FF   // strb wzr, [sp, #0x18]
    private static let ldrbW8X4_7: UInt32 = 0x3940_1C88       // ldrb w8, [x4, #7]
    private static let strbW8SP_0x19: UInt32 = 0x3900_67E8    // strb w8, [sp, #0x19]
    private static let ldrX8X4_8: UInt32 = 0xF940_0488        // ldr  x8, [x4, #8]
    private static let sturX8SP_0x1A: UInt32 = 0xF801_A3E8    // stur x8, [sp, #0x1a]
    private static let ldrX8X4_0x10: UInt32 = 0xF940_0888     // ldr  x8, [x4, #0x10]
    private static let sturX8SP_0x22: UInt32 = 0xF802_23E8    // stur x8, [sp, #0x22]
    private static let addX4SP_0x10: UInt32 = 0x9100_43E4     // add  x4, sp, #0x10
    private static let movX5_0x1A: UInt32 = 0xD280_0345       // mov  x5, #0x1a (26)
    private static let ldpX29X30PostIdx30: UInt32 = 0xA8C3_7BFD // ldp x29, x30, [sp], #0x30
    private static let ldrbW9X4_7: UInt32 = 0x3940_1C89       // ldrb w9, [x4, #7]
    private static let ldrbW10X4_8: UInt32 = 0x3940_208A      // ldrb w10, [x4, #8]
    private static let cmpW9_5: UInt32 = 0x7100_153F          // cmp  w9, #5
    private static let cmpW10_11: UInt32 = 0x7100_2D5F        // cmp  w10, #11
    private static let ldrX8X4: UInt32 = 0xF940_0088          // ldr  x8, [x4]
    private static let strX8SP_0x10: UInt32 = 0xF900_0BE8     // str  x8, [sp, #0x10]
    private static let strX8SP_0x18: UInt32 = 0xF900_0FE8     // str  x8, [sp, #0x18]
    private static let strX8SP_0x20: UInt32 = 0xF900_13E8     // str  x8, [sp, #0x20]
    private static let ldrhW8X4_0x18: UInt32 = 0x7940_3088    // ldrh w8, [x4, #0x18]
    private static let strhW8SP_0x28: UInt32 = 0x7900_53E8    // strh w8, [sp, #0x28]
    private static let cselW9WzrW9Eq: UInt32 = 0x1A89_03E9    // csel w9, wzr, w9, eq
    private static let strbW9SP_0x17: UInt32 = 0x3900_5FE9    // strb w9, [sp, #0x17]
    private static let cmpW10_12: UInt32 = 0x7100_315F        // cmp  w10, #12
    private static let movW8_11: UInt32 = 0x5280_0168         // mov  w8, #11
    private static let cselW10W8WzrEq: UInt32 = 0x1A9F_010A   // csel w10, w8, wzr, eq
    private static let strbW10SP_0x18: UInt32 = 0x3900_63EA   // strb w10, [sp, #0x18]

    private struct Sites {
        let dispatchHook: UInt64
        let vendorDefinedEvent: UInt64
        let existingCave: UInt64?
    }

    public init() {}

    public func resolve(in image: BinaryImage) throws -> [PatchRecord] {
        let layout = try MachOLayout(image: image)
        guard !layout.executableFileRanges.isEmpty else {
            throw PatchfinderError.missingAnchor("executable text ranges")
        }

        let sites = try discoverSites(in: image, layout: layout)
        let cave: UInt64
        if let existing = sites.existingCave {
            cave = existing
        } else {
            cave = try resolvePaddingCave(sites: sites, in: image, layout: layout)
        }

        let shim = try buildShim(cave: cave, vendorDefinedEvent: sites.vendorDefinedEvent, layout: layout)
        guard UInt64(shim.count) == Self.shimWordCount else {
            throw PatchfinderError.noCandidate(
                "internal error: expected \(Self.shimWordCount) shim words, built \(shim.count)"
            )
        }

        let dispatchOrig = try Self.encodeDirectBranch(
            from: sites.dispatchHook,
            to: sites.vendorDefinedEvent,
            link: true,
            layout: layout,
            description: "AppleSPUHIDDriver original bl IOHIDEvent::vendorDefinedEvent"
        )
        let dispatchRepl = try Self.encodeDirectBranch(
            from: sites.dispatchHook,
            to: cave,
            link: true,
            layout: layout,
            description: "AppleSPUHIDDriver dispatchHook -> wakeGestureShim"
        )

        var records: [PatchRecord] = []
        records.reserveCapacity(Int(Self.shimWordCount) + 1)

        for (index, word) in shim.enumerated() {
            let off = cave + UInt64(index) * 4
            records.append(PatchRecord(
                id: "kernel.hybrid-wake-gesture.shim.\(index)",
                component: "kernelcache",
                offset: off,
                original: 0,
                replacement: word,
                summary: "AppleSPU wake-gesture 22H390->24B156 report translation & bounds shim word \(index)",
                evidence: [
                    "22H390 AOP (0x104e49c) emits 24B type 6 gesture report; 24B156 AOP (0x10515b4) & CoreMotion (0x1a8b359c0) expect 26B with config@0x07 and propertyC@0x08",
                    "24B156 CoreMotion +[CMWakeGestureManager toConfig:] asserts config != 5 and +toPropertyC: asserts propertyC < 12",
                ]
            ))
        }

        records.append(PatchRecord(
            id: "kernel.hybrid-wake-gesture.dispatch-hook",
            component: "kernelcache",
            offset: sites.dispatchHook,
            original: dispatchOrig,
            replacement: dispatchRepl,
            summary: "Route AppleSPUHIDDriver::dispatchVendorDefinedEvent through wake-gesture report bridge shim",
            evidence: [
                "AppleSPUHIDDriver::dispatchVendorDefinedEvent @ \(sites.dispatchHook.hex) -> IOHIDEvent::vendorDefinedEvent @ \(sites.vendorDefinedEvent.hex)",
                "Non-gesture and non-type-6 reports tail-branch directly to IOHIDEvent::vendorDefinedEvent untouched",
            ]
        ))

        try validateStateConsistency(records: records, existingCave: sites.existingCave, in: image)
        return records
    }

    // MARK: - Semantic Anchor Discovery

    private func discoverSites(in image: BinaryImage, layout: MachOLayout) throws -> Sites {
        var matches: [(anchor: UInt64, range: Range<UInt64>)] = []

        for range in layout.executableFileRanges {
            guard range.upperBound >= range.lowerBound + 0x34 else { continue }
            var cursor = (range.lowerBound + 3) & ~UInt64(3)
            let last = range.upperBound - 0x34
            while cursor <= last {
                if try image.readUInt32(at: cursor) == Self.ldrbW8X19_0x113,
                   try image.readUInt32(at: cursor + 0x04) == Self.cmpW8_1,
                   let bneTarget = Self.decodeCondBranch(
                       try image.readUInt32(at: cursor + 0x08), at: cursor + 0x08, expectCond: 0x1
                   ),
                   range.contains(bneTarget),
                   try image.readUInt32(at: cursor + 0x0C) == Self.movX5X0,
                   try image.readUInt32(at: cursor + 0x10) == Self.ldrW1X19_0x100,
                   try image.readUInt32(at: cursor + 0x14) == Self.ldrW2X19_0x104,
                   try image.readUInt32(at: cursor + 0x18) == Self.movX0X20,
                   try image.readUInt32(at: cursor + 0x1C) == Self.movW3_0,
                   try image.readUInt32(at: cursor + 0x20) == Self.movX4X21,
                   try image.readUInt32(at: cursor + 0x24) == Self.movW6_0,
                   let cbzTarget = Self.decodeCBZ(
                       try image.readUInt32(at: cursor + 0x2C),
                       at: cursor + 0x2C,
                       expectReg: 0,
                       expect64Bit: true,
                       expectNonZero: false
                   ),
                   cbzTarget == bneTarget,
                   try image.readUInt32(at: cursor + 0x30) == Self.movX20X0
                {
                    matches.append((cursor, range))
                }
                cursor += 4
            }
        }

        guard matches.count == 1 else {
            throw PatchfinderError.noCandidate(
                "expected unique AppleSPUHIDDriver::dispatchVendorDefinedEvent anchor, found \(matches.count)"
            )
        }

        let dispatchHook = matches[0].anchor + 0x28
        let hookWord = try image.readUInt32(at: dispatchHook)
        guard let blTarget = Self.decodeDirectBranch(hookWord, at: dispatchHook, expectLink: true, layout: layout),
              layout.executableFileRanges.contains(where: { $0.contains(blTarget) })
        else {
            throw PatchfinderError.missingAnchor("AppleSPUHIDDriver::dispatchVendorDefinedEvent bl target invalid")
        }

        // Clean state: `bl` points directly at `IOHIDEvent::vendorDefinedEvent`.
        if try isVendorDefinedEvent(at: blTarget, in: image, layout: layout) {
            return Sites(
                dispatchHook: dispatchHook,
                vendorDefinedEvent: blTarget,
                existingCave: nil
            )
        }

        // Patched state: `bl` points at our 63-word cave, whose word 12 (`b vde`)
        // and word 33 (`bl vde`) both target `IOHIDEvent::vendorDefinedEvent`.
        let cave = blTarget
        let caveBytes = Self.shimWordCount * 4
        guard cave + caveBytes <= UInt64(image.count),
              layout.executableFileRanges.contains(where: { $0.contains(cave) && $0.contains(cave + caveBytes - 4) })
        else {
            throw PatchfinderError.noCandidate(
                "unexpected bl target at AppleSPUHIDDriver::dispatchVendorDefinedEvent (\(blTarget.hex))"
            )
        }

        let tailOff = cave + 12 * 4
        let callOff = cave + 33 * 4
        guard let tailTarget = Self.decodeDirectBranch(try image.readUInt32(at: tailOff), at: tailOff, expectLink: false, layout: layout),
              let callTarget = Self.decodeDirectBranch(try image.readUInt32(at: callOff), at: callOff, expectLink: true, layout: layout),
              tailTarget == callTarget,
              try isVendorDefinedEvent(at: tailTarget, in: image, layout: layout)
        else {
            throw PatchfinderError.noCandidate("corrupt wake-gesture shim IOHIDEvent::vendorDefinedEvent targets")
        }

        return Sites(
            dispatchHook: dispatchHook,
            vendorDefinedEvent: tailTarget,
            existingCave: cave
        )
    }

    /// Semantically verifies `IOHIDEvent::vendorDefinedEvent`: `pacibsp` prologue
    /// and the unique 3-word header store sequence (`strh w25, [x8, #0x10];
    /// strh w24, [x8, #0x12]; stp w22, w21, [x8, #0x14]`) within `+0x120` bytes.
    /// Remains invariant even after `KernelHybridDevMotionResolver` is applied.
    private func isVendorDefinedEvent(
        at offset: UInt64,
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> Bool {
        guard let range = layout.executableFileRanges.first(where: { $0.contains(offset) }),
              offset + 16 <= range.upperBound,
              try image.readUInt32(at: offset) == ARM64.pacibsp
        else {
            return false
        }
        let scanEnd = min(range.upperBound, offset + 0x120)
        var cursor = offset + 4
        while cursor + 12 <= scanEnd {
            if try image.readUInt32(at: cursor) == Self.strhW25X8_0x10,
               try image.readUInt32(at: cursor + 4) == Self.strhW24X8_0x12,
               try image.readUInt32(at: cursor + 8) == Self.stpW22W21X8_0x14
            {
                return true
            }
            cursor += 4
        }
        return false
    }

    // MARK: - Shim Assembly & Cave Selection

    /// Assembles the 63-word (`252`-byte) ARM64 compatibility shim.
    ///
    /// Calling convention: identical to `IOHIDEvent::vendorDefinedEvent`:
    /// - `x0`: `timestamp`, `w1`: `usagePage`, `w2`: `usage`, `w3`: `version`
    /// - `x4`: `data`, `x5`: `length`, `w6`: `options`, returns `IOHIDEvent*` in `x0`.
    /// - Scratch registers `w8/w9/w10` are caller-saved and dead at the hook site.
    /// - Stack frame on slow paths: 48 bytes (`0x30`, 16-byte aligned SP);
    ///   private 32-byte outgoing report buffer at `[sp + 0x10 .. sp + 0x30)`
    ///   (never mutates caller-owned `IOMemoryDescriptor` memory).
    /// - Direct branches `b`/`bl` to `IOHIDEvent::vendorDefinedEvent` use 26-bit
    ///   signed word offsets (±128 MB range, validated via `encodeDirectBranch`).
    private func buildShim(
        cave: UInt64,
        vendorDefinedEvent: UInt64,
        layout: MachOLayout
    ) throws -> [UInt32] {
        var words: [UInt32] = []
        words.reserveCapacity(Int(Self.shimWordCount))

        let fastPath = cave + 12 * 4
        let check24 = cave + 13 * 4
        let callVDE = cave + 31 * 4
        let check26 = cave + 36 * 4
        let sanitize26 = cave + 45 * 4

        let tailVDE = try Self.encodeDirectBranch(
            from: fastPath,
            to: vendorDefinedEvent,
            link: false,
            layout: layout,
            description: "wakeGestureShim fast-path tail-branch IOHIDEvent::vendorDefinedEvent"
        )
        let callVDEInsn = try Self.encodeDirectBranch(
            from: cave + 33 * 4,
            to: vendorDefinedEvent,
            link: true,
            layout: layout,
            description: "wakeGestureShim slow-path bl IOHIDEvent::vendorDefinedEvent"
        )
        let bCallVDE = try Self.encodeDirectBranch(
            from: cave + 62 * 4,
            to: callVDE,
            link: false,
            layout: layout,
            description: "wakeGestureShim sanitize26 -> callVDE"
        )

        // --- Fast-path filter (words 0..12) ---
        // 0:  cbz  x4, fast_path             (NULL data -> pass through)
        words.append(Self.encodeCBZ(reg: 4, is64Bit: true, isNonZero: false, from: cave + 0 * 4, to: fastPath)!)
        // 1:  and  w8, w1, #0xffff           (mask usagePage to uint16_t)
        words.append(Self.andW8W1_0xFFFF)
        // 2:  mov  w9, #0xff0c               (kHIDPage_AppleVendorMotion)
        words.append(Self.movW9_0xFF0C)
        // 3:  cmp  w8, w9
        words.append(Self.cmpW8W9)
        // 4:  b.ne fast_path
        words.append(Self.encodeCondBranch(cond: 0x1, from: cave + 4 * 4, to: fastPath)!)
        // 5:  and  w8, w2, #0xffff           (mask usage to uint16_t)
        words.append(Self.andW8W2_0xFFFF)
        // 6:  cmp  w8, #3                    (usage 3 = AppleSPU gesture)
        words.append(Self.cmpW8_3)
        // 7:  b.ne fast_path
        words.append(Self.encodeCondBranch(cond: 0x1, from: cave + 7 * 4, to: fastPath)!)
        // 8:  cmp  x5, #0x18                 (24B = 22H390 type 6 LTW report)
        words.append(Self.cmpX5_0x18)
        // 9:  b.eq check_24
        words.append(Self.encodeCondBranch(cond: 0x0, from: cave + 9 * 4, to: check24)!)
        // 10: cmp  x5, #0x1a                 (26B = 24B156 type 6 LTW report)
        words.append(Self.cmpX5_0x1A)
        // 11: b.eq check_26
        words.append(Self.encodeCondBranch(cond: 0x0, from: cave + 11 * 4, to: check26)!)
        // 12: b    IOHIDEvent::vendorDefinedEvent  (fast_path tail-call)
        words.append(tailVDE)

        // --- Case A: 24B 22H390 type 6 -> 26B 24B156 wire format (words 13..30) ---
        // 13: ldrb w8, [x4]                  (data[0] == report type)
        words.append(Self.ldrbW8X4)
        // 14: cmp  w8, #6                    (type 6 = WakeGesture / LTW)
        words.append(Self.cmpW8_6)
        // 15: b.ne fast_path                 (other 24B report -> untouched)
        words.append(Self.encodeCondBranch(cond: 0x1, from: cave + 15 * 4, to: fastPath)!)
        // 16: stp  x29, x30, [sp, #-0x30]!   (48B 16-byte aligned frame; buf = sp + 0x10)
        words.append(Self.stpX29X30PreIdx30)
        // 17: ldr  w8, [x4]                  (bytes 0..3: type, notification, startPose, viewPose)
        words.append(Self.ldrW8X4)
        // 18: str  w8, [sp, #0x10]           (buf[0..3])
        words.append(Self.strW8SP_0x10)
        // 19: ldrh w8, [x4, #4]              (bytes 4..5: runMode, hostPowerState)
        words.append(Self.ldrhW8X4_4)
        // 20: strh w8, [sp, #0x14]           (buf[4..5])
        words.append(Self.strhW8SP_0x14)
        // 21: ldrb w8, [x4, #6]              (byte 6: inferredOrientation)
        words.append(Self.ldrbW8X4_6)
        // 22: strb w8, [sp, #0x16]           (buf[6])
        words.append(Self.strbW8SP_0x16)
        // 23: strb wzr, [sp, #0x17]          (buf[7] = 0: config; valid, != 5)
        words.append(Self.strbWzrSP_0x17)
        // 24: strb wzr, [sp, #0x18]          (buf[8] = 0: propertyC; valid, < 12)
        words.append(Self.strbWzrSP_0x18)
        // 25: ldrb w8, [x4, #7]              (22H390 byte 7: isSuppressionActive)
        words.append(Self.ldrbW8X4_7)
        // 26: strb w8, [sp, #0x19]           (24B156 buf[9]: isSuppressionActive)
        words.append(Self.strbW8SP_0x19)
        // 27: ldr  x8, [x4, #8]              (22H390 bytes 8..15: timestamp1)
        words.append(Self.ldrX8X4_8)
        // 28: stur x8, [sp, #0x1a]           (24B156 buf[10..17]: timestamp1)
        words.append(Self.sturX8SP_0x1A)
        // 29: ldr  x8, [x4, #0x10]           (22H390 bytes 16..23: timestamp2)
        words.append(Self.ldrX8X4_0x10)
        // 30: stur x8, [sp, #0x22]           (24B156 buf[18..25]: timestamp2)
        words.append(Self.sturX8SP_0x22)

        // --- Shared slow-path call & return (words 31..35) ---
        // 31: add  x4, sp, #0x10             (arg4 data = stack buf)
        words.append(Self.addX4SP_0x10)
        // 32: mov  x5, #0x1a                 (arg5 length = 26)
        words.append(Self.movX5_0x1A)
        // 33: bl   IOHIDEvent::vendorDefinedEvent
        words.append(callVDEInsn)
        // 34: ldp  x29, x30, [sp], #0x30     (restore frame & LR)
        words.append(Self.ldpX29X30PostIdx30)
        // 35: ret
        words.append(ARM64.ret)

        // --- Case B: 26B type 6 defense-in-depth sanitizer (words 36..62) ---
        // Maps propertyC (offset 0x08): <=11 unchanged, 12 -> 11, >=13 -> 0;
        // maps config (offset 0x07): 5 -> 0, else unchanged. Leaves all other
        // bytes and length (26) untouched.
        // 36: ldrb w8, [x4]                  (data[0] == report type)
        words.append(Self.ldrbW8X4)
        // 37: cmp  w8, #6                    (type 6?)
        words.append(Self.cmpW8_6)
        // 38: b.ne fast_path
        words.append(Self.encodeCondBranch(cond: 0x1, from: cave + 38 * 4, to: fastPath)!)
        // 39: ldrb w9, [x4, #7]              (config)
        words.append(Self.ldrbW9X4_7)
        // 40: ldrb w10, [x4, #8]             (propertyC)
        words.append(Self.ldrbW10X4_8)
        // 41: cmp  w9, #5                    (toConfig: asserts iff == 5)
        words.append(Self.cmpW9_5)
        // 42: b.eq sanitize_26
        words.append(Self.encodeCondBranch(cond: 0x0, from: cave + 42 * 4, to: sanitize26)!)
        // 43: cmp  w10, #11                  (toPropertyC: asserts iff >= 12)
        words.append(Self.cmpW10_11)
        // 44: b.ls fast_path                 (both valid -> untouched tail-call)
        words.append(Self.encodeCondBranch(cond: 0x9, from: cave + 44 * 4, to: fastPath)!)
        // 45: stp  x29, x30, [sp, #-0x30]!   (sanitize_26: 48B aligned frame)
        words.append(Self.stpX29X30PreIdx30)
        // 46: ldr  x8, [x4]                  (copy bytes 0..7)
        words.append(Self.ldrX8X4)
        // 47: str  x8, [sp, #0x10]
        words.append(Self.strX8SP_0x10)
        // 48: ldr  x8, [x4, #8]              (copy bytes 8..15)
        words.append(Self.ldrX8X4_8)
        // 49: str  x8, [sp, #0x18]
        words.append(Self.strX8SP_0x18)
        // 50: ldr  x8, [x4, #0x10]           (copy bytes 16..23)
        words.append(Self.ldrX8X4_0x10)
        // 51: str  x8, [sp, #0x20]
        words.append(Self.strX8SP_0x20)
        // 52: ldrh w8, [x4, #0x18]           (copy bytes 24..25)
        words.append(Self.ldrhW8X4_0x18)
        // 53: strh w8, [sp, #0x28]
        words.append(Self.strhW8SP_0x28)
        // 54: cmp  w9, #5                    (config == 5 -> 0, else unchanged)
        words.append(Self.cmpW9_5)
        // 55: csel w9, wzr, w9, eq
        words.append(Self.cselW9WzrW9Eq)
        // 56: strb w9, [sp, #0x17]           (buf[7] = sanitized config)
        words.append(Self.strbW9SP_0x17)
        // 57: cmp  w10, #12                  (propertyC < 12 -> already copied unchanged)
        words.append(Self.cmpW10_12)
        // 58: b.lo call_vde
        words.append(Self.encodeCondBranch(cond: 0x3, from: cave + 58 * 4, to: callVDE)!)
        // 59: mov  w8, #11                   (12 -> 11, >=13 -> 0)
        words.append(Self.movW8_11)
        // 60: csel w10, w8, wzr, eq
        words.append(Self.cselW10W8WzrEq)
        // 61: strb w10, [sp, #0x18]          (buf[8] = sanitized propertyC)
        words.append(Self.strbW10SP_0x18)
        // 62: b    call_vde
        words.append(bCallVDE)

        return words
    }

    private func resolvePaddingCave(
        sites: Sites,
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> UInt64 {
        let searchRanges = (try? normalKernelExecutableRanges(in: image, layout: layout))
            ?? layout.executableFileRanges
        let minimumWords = Self.headSlackWords + Self.shimWordCount + Self.tailReserveWords

        var candidates: [(offset: UInt64, words: UInt64)] = []
        for range in searchRanges {
            var cursor = (range.lowerBound + 3) & ~UInt64(3)
            while cursor + 4 <= range.upperBound {
                if try image.readUInt32(at: cursor) == 0 {
                    let runStart = cursor
                    var count: UInt64 = 0
                    while cursor + 4 <= range.upperBound, try image.readUInt32(at: cursor) == 0 {
                        count += 1
                        cursor += 4
                    }
                    if count >= minimumWords {
                        candidates.append((runStart, count))
                    }
                } else {
                    cursor += 4
                }
            }
        }
        candidates.sort { $0.words == $1.words ? $0.offset < $1.offset : $0.words > $1.words }

        for candidate in candidates {
            let cave = candidate.offset + Self.headSlackWords * 4
            if (try? buildShim(cave: cave, vendorDefinedEvent: sites.vendorDefinedEvent, layout: layout)) != nil,
               (try? Self.encodeDirectBranch(
                   from: sites.dispatchHook, to: cave, link: true, layout: layout, description: "dispatchHook"
               )) != nil
            {
                return cave
            }
        }
        throw PatchfinderError.noCandidate("reachable padding cave for hybrid wake-gesture shim")
    }

    private func validateStateConsistency(
        records: [PatchRecord],
        existingCave: UInt64?,
        in image: BinaryImage
    ) throws {
        var sawClean = false
        var sawPatched = false
        for record in records {
            let actual = try image.bytes(at: record.offset, count: record.originalBytes.count)
            if actual == record.originalBytes {
                sawClean = true
            } else if actual == record.replacementBytes {
                sawPatched = true
            } else {
                throw PatchfinderError.preimageMismatch(
                    id: record.id,
                    offset: record.offset,
                    expected: record.originalBytes,
                    found: actual
                )
            }
        }
        if sawClean && sawPatched {
            throw PatchfinderError.noCandidate(
                "mixed wake-gesture patch state (existingCave=\(existingCave.map { String(format: "0x%llx", $0) } ?? "nil"))"
            )
        }
    }

    // MARK: - Fileset & ARM64 Encoding Helpers

    private func normalKernelExecutableRanges(in image: BinaryImage, layout: MachOLayout) throws -> [Range<UInt64>] {
        let filesetRanges = try filesetKernelTextExecRanges(in: image)
        if !filesetRanges.isEmpty {
            return filesetRanges
        }
        var ranges: [Range<UInt64>] = []
        for sec in layout.sections where sec.segmentName == "__TEXT_EXEC" && sec.name == "__text" {
            let start = sec.fileOffset
            let end = start + sec.size
            if end <= UInt64(image.count) && start < end {
                ranges.append(start..<end)
            }
        }
        return ranges.isEmpty ? layout.executableFileRanges : ranges
    }

    private func filesetKernelTextExecRanges(in image: BinaryImage) throws -> [Range<UInt64>] {
        guard image.count >= 32 else { return [] }
        let ncmds = try image.readUInt32(at: 16)
        var cmdOff: UInt64 = 32
        var kernelEntryOff: UInt64?
        for _ in 0..<ncmds {
            guard cmdOff + 8 <= UInt64(image.count) else { break }
            let cmd = try image.readUInt32(at: cmdOff)
            let cmdSize = UInt64(try image.readUInt32(at: cmdOff + 4))
            guard cmdSize >= 8, cmdOff + cmdSize <= UInt64(image.count) else { break }
            if cmd == 0x8000_0035, cmdSize >= 32 { // LC_FILESET_ENTRY
                let fileOff = try image.readUInt64(at: cmdOff + 16)
                let strOff = UInt64(try image.readUInt32(at: cmdOff + 24))
                if strOff < cmdSize {
                    let nameBytes = try image.bytes(at: cmdOff + strOff, count: Int(cmdSize - strOff))
                    let nul = nameBytes.firstIndex(of: 0) ?? nameBytes.endIndex
                    if String(decoding: nameBytes[..<nul], as: UTF8.self) == "com.apple.kernel" {
                        kernelEntryOff = fileOff
                        break
                    }
                }
            }
            cmdOff += cmdSize
        }
        guard let entryOff = kernelEntryOff, entryOff + 32 <= UInt64(image.count) else { return [] }
        let kCmdCount = try image.readUInt32(at: entryOff + 16)
        var kCmdOff = entryOff + 32
        var ranges: [Range<UInt64>] = []
        for _ in 0..<kCmdCount {
            guard kCmdOff + 8 <= UInt64(image.count) else { break }
            let cmd = try image.readUInt32(at: kCmdOff)
            let cmdSize = UInt64(try image.readUInt32(at: kCmdOff + 4))
            guard cmdSize >= 8, kCmdOff + cmdSize <= UInt64(image.count) else { break }
            if cmd == 0x19, cmdSize >= 72 { // LC_SEGMENT_64
                let segBytes = try image.bytes(at: kCmdOff + 8, count: 16)
                let segNul = segBytes.firstIndex(of: 0) ?? segBytes.endIndex
                if String(decoding: segBytes[..<segNul], as: UTF8.self) == "__TEXT_EXEC" {
                    let sectCount = try image.readUInt32(at: kCmdOff + 64)
                    var sectOff = kCmdOff + 72
                    for _ in 0..<sectCount {
                        guard sectOff + 80 <= kCmdOff + cmdSize else { break }
                        let sectBytes = try image.bytes(at: sectOff, count: 16)
                        let sectNul = sectBytes.firstIndex(of: 0) ?? sectBytes.endIndex
                        if String(decoding: sectBytes[..<sectNul], as: UTF8.self) == "__text" {
                            let size = try image.readUInt64(at: sectOff + 40)
                            let fileOff = UInt64(try image.readUInt32(at: sectOff + 48))
                            if size > 0, fileOff + size <= UInt64(image.count) {
                                ranges.append(fileOff..<(fileOff + size))
                            }
                        }
                        sectOff += 80
                    }
                }
            }
            kCmdOff += cmdSize
        }
        return ranges
    }

    private static func decodeCondBranch(_ word: UInt32, at offset: UInt64, expectCond: UInt32) -> UInt64? {
        guard (word & 0xFF00_001F) == (0x5400_0000 | (expectCond & 0xF)) else { return nil }
        var imm19 = Int64((word >> 5) & 0x7_FFFF)
        if (imm19 & (1 << 18)) != 0 { imm19 -= (1 << 19) }
        let target = Int64(bitPattern: offset) &+ imm19 * 4
        guard target >= 0 else { return nil }
        return UInt64(bitPattern: target)
    }

    private static func decodeCBZ(
        _ word: UInt32,
        at offset: UInt64,
        expectReg: UInt32,
        expect64Bit: Bool,
        expectNonZero: Bool
    ) -> UInt64? {
        let sf: UInt32 = expect64Bit ? 0x8000_0000 : 0
        let op: UInt32 = expectNonZero ? 0x3500_0000 : 0x3400_0000
        guard (word & 0xFF00_001F) == (sf | op | (expectReg & 0x1F)) else { return nil }
        var imm19 = Int64((word >> 5) & 0x7_FFFF)
        if (imm19 & (1 << 18)) != 0 { imm19 -= (1 << 19) }
        let target = Int64(bitPattern: offset) &+ imm19 * 4
        guard target >= 0 else { return nil }
        return UInt64(bitPattern: target)
    }

    private static func encodeCondBranch(cond: UInt32, from: UInt64, to: UInt64) -> UInt32? {
        let delta = Int64(bitPattern: to) - Int64(bitPattern: from)
        guard delta.isMultiple(of: 4) else { return nil }
        let words = delta / 4
        guard words >= -(1 << 18), words < (1 << 18) else { return nil }
        return 0x5400_0000 | (UInt32(truncatingIfNeeded: words) & 0x7_FFFF) << 5 | (cond & 0xF)
    }

    private static func encodeCBZ(
        reg: UInt32,
        is64Bit: Bool,
        isNonZero: Bool,
        from: UInt64,
        to: UInt64
    ) -> UInt32? {
        let delta = Int64(bitPattern: to) - Int64(bitPattern: from)
        guard delta.isMultiple(of: 4) else { return nil }
        let words = delta / 4
        guard words >= -(1 << 18), words < (1 << 18) else { return nil }
        let sf: UInt32 = is64Bit ? 0x8000_0000 : 0
        let op: UInt32 = isNonZero ? 0x3500_0000 : 0x3400_0000
        return sf | op | (UInt32(truncatingIfNeeded: words) & 0x7_FFFF) << 5 | (reg & 0x1F)
    }

    private static func decodeDirectBranch(
        _ word: UInt32,
        at offset: UInt64,
        expectLink: Bool,
        layout: MachOLayout
    ) -> UInt64? {
        let op = expectLink ? UInt32(0x9400_0000) : UInt32(0x1400_0000)
        guard (word & 0xFC00_0000) == op else { return nil }
        var imm26 = Int64(word & 0x03FF_FFFF)
        if (imm26 & (1 << 25)) != 0 { imm26 -= (1 << 26) }
        guard let fromVA = layout.virtualAddress(forFileOffset: offset) else { return nil }
        let targetVA = UInt64(bitPattern: Int64(bitPattern: fromVA) &+ imm26 * 4)
        return layout.fileOffset(forVirtualAddress: targetVA)
    }

    private static func encodeDirectBranch(
        from: UInt64,
        to: UInt64,
        link: Bool,
        layout: MachOLayout,
        description: String
    ) throws -> UInt32 {
        guard let fromVA = layout.virtualAddress(forFileOffset: from),
              let toVA = layout.virtualAddress(forFileOffset: to)
        else {
            throw PatchfinderError.noCandidate("unmapped branch endpoint for \(description)")
        }
        let delta = Int64(bitPattern: toVA) - Int64(bitPattern: fromVA)
        guard delta.isMultiple(of: 4) else {
            throw PatchfinderError.noCandidate("unaligned branch for \(description)")
        }
        let words = delta / 4
        guard words >= -(1 << 25), words < (1 << 25) else {
            throw PatchfinderError.noCandidate("branch out of range for \(description)")
        }
        let op = link ? UInt32(0x9400_0000) : UInt32(0x1400_0000)
        return op | (UInt32(truncatingIfNeeded: words) & 0x03FF_FFFF)
    }
}
