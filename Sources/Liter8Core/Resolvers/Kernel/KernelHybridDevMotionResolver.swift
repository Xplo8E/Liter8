import Foundation

/// Pads `22H390` `AppleSPU` `devmotion` `VendorDefined` HID events (`0xff0c` /
/// usages `4, 5, 7, 8`) with the 8-byte iOS 27 (`24B156`) trailing sentinel so
/// `24B156` `CoreMotion` and `locationd` accept live device-motion reports.
///
/// ## Observed `22H390` vs `24B156` Binary & Live-Device Evidence
/// - Live `iPhone11,6` (`d331pap`, `24B156` userland on 964-record `22H390`
///   kernel): `SpringBoard(CoreMotion)[379]` requests `ReportInterval = 16667`
///   (60 Hz) on `{0xff0c, 5}` (`devmotion6`) and logs
///   `<Fault>: Bad device motion report,type,<private>,size,<private>`
///   (`451x` in `weather_syslog.txt`, `391x` in 14 s `maps_gps_syslog.txt`),
///   dropping every report. `ioreg` reports `ReportDescriptor` length `0x64`
///   (100 bytes) on `devmotion` (`65292/4`), `devmotion6` (`65292/5`), and
///   `devmotion10` (`65292/8`).
/// - Expected payload size tables for report types `1..4` (`uint64_t[4]`):
///   - `22H390` `locationd` (`0x1b773c8`) & iOS 18.1 Sim `CoreMotion`:
///     `(5, 100, 52, 52)`.
///   - `24B156` `locationd` (`0x1bb9950`) & `24B156` `CoreMotion` (`DSC.11`
///     `fo=0x734060`): `(5, 108, 60, 60)` (+8 bytes on types `2, 3, 4`).
/// - New trailing 8-byte field layout is identical in both `24B156` consumers:
///   - `CoreMotion` type 2 (`0x1a874b33c`): `ldur d0, [x23, #0x64]; stur d0, [x19, #0x74]`
///   - `CoreMotion` type 3/4 (`0x1a874b17c`): `ldur d0, [sp, #0x94]; stur d0, [x19, #0x74]`
///   - `locationd` (`0x1005834f8`): `ldur d0, [sp, #0x94]; stur d0, [x19, #0x74]`
/// - Default uninitialized sentinel for `[out + 0x74]` is bit-for-bit identical
///   in both `24B156` `CoreMotion` (`DSC.11` `fo=0x732270`) and `24B156`
///   `locationd` (`0x1bb3de0`): `00 00 80 bf 00 00 00 00`
///   (`uint64_t = 0x00000000_bf800000`, i.e., `float -1.0f` + `uint32_t 0`).
/// - In `22H390` `kc22`, `AppleSPU` groups `usagePage == 0xff0c` with usages
///   `{4, 5, 7, 8}` (`0x243163c..0x2431664`) and calls
///   `IOHIDEvent::vendorDefinedEvent` (`0x2b1ed14`) at `0x245aa10` with
///   `version = 0` (`mov w3, #0`) and `options = 0` (`mov w6, #0`).
///
/// ## Semantic Resolution Strategy (Zero Hardcoded Offsets)
/// 1. Scan `executableFileRanges` for the unique `IOHIDEvent::vendorDefinedEvent`
///    header sequence `strh w25, [x8, #0x10]; strh w24, [x8, #0x12];
///    stp w22, w21, [x8, #0x14]`.
/// 2. Validate surrounding prologue/body instructions (`mov w27, w21` or
///    `bl prepareCave`, `add x1, x27/x21, #0x1c`, `mov x0, x19`, `bl`, `tbz`,
///    `ldr x8, [x19, #0x10]`, `mov w9, #1`, `mov w10, #2`, `str/stp` stores,
///    `add x0, x8, #0x1c; mov x1, x20; mov x2, x27; bl _memcpy/copyAndPadCave`).
/// 3. Emit a 40-word shim strictly inside `com.apple.kernel.__TEXT_EXEC,__text`
///    (`headSlackWords = 2816`, `tailReserveWords = 448`, disjoint from
///    `Sysctl`@64, `IOMFB`@256, `HIDEvent`@512, `IOGPU`@1024, `PrivGrant`@1536,
///    `WorkloopFlag`@1792, `IOSurface`@2048, `BatteryPack`@2304,
///    `SkywalkSysctls`@2560, and tail `exec-handle-sugid`) plus 3 inline edits
///    (43 records total).
/// 4. Enforce all-clean or all-patched state consistency; fail closed on
///    missing/ambiguous/mixed/corrupt states or insufficient cave space (so
///    `24B156` `kc24.bin`, whose largest zero run is 16 words, fails closed).
public struct KernelHybridDevMotionResolver: Sendable {
    public static let name = "kernel-hybrid-devmotion"

    /// Disjoint slot past `KernelHybridBatteryPackResolver` (`headSlack = 2304`,
    /// `0xe4b0e4`) and Round 5 `KernelHybridSkywalkSysctlsResolver`
    /// (`headSlack = 2560`, 118 words ending at `+2678` / `0xe4b570` on `22H390`),
    /// and well ahead of tail `exec-handle-sugid` (`+3279` / `0xe4bed4` on `22H390`).
    private static let headSlackWords: UInt64 = 2816
    private static let tailReserveWords: UInt64 = 448

    // Cave block sizes (total 40 words = 160 bytes).
    private static let prepareCaveWords: UInt64 = 29
    private static let copyCaveWords: UInt64 = 11
    private static let shimWordCount: UInt64 = prepareCaveWords + copyCaveWords

    // Exact instruction words in `IOHIDEvent::vendorDefinedEvent` (`22H390`).
    private static let movW27W21: UInt32 = 0x2A15_03FB          // mov w27, w21
    private static let movW21W27: UInt32 = 0x2A1B_03F5          // mov w21, w27
    private static let addX1X27_0x1C: UInt32 = 0x9100_7361      // add x1, x27, #0x1c
    private static let addX1X21_0x1C: UInt32 = 0x9100_72A1      // add x1, x21, #0x1c
    private static let movX0X19: UInt32 = 0xAA13_03E0           // mov x0, x19
    private static let ldrX8X19_0x10: UInt32 = 0xF940_0A68      // ldr x8, [x19, #0x10]
    private static let movW9_1: UInt32 = 0x5280_0029            // mov w9, #1
    private static let movW10_2: UInt32 = 0x5280_004A           // mov w10, #2
    private static let strX10X19_0x40: UInt32 = 0xF900_226A     // str x10, [x19, #0x40]
    private static let strX26X19_0x30: UInt32 = 0xF900_1A7A     // str x26, [x19, #0x30]
    private static let strW23X19_0x48: UInt32 = 0xB900_4A77     // str w23, [x19, #0x48]
    private static let stpW9W23X8_0x4: UInt32 = 0x2900_DD09     // stp w9, w23, [x8, #0x4]
    private static let strhW25X8_0x10: UInt32 = 0x7900_2119     // strh w25, [x8, #0x10]
    private static let strhW24X8_0x12: UInt32 = 0x7900_2518     // strh w24, [x8, #0x12]
    private static let stpW22W21X8_0x14: UInt32 = 0x2902_D516   // stp w22, w21, [x8, #0x14]
    private static let addX0X8_0x1C: UInt32 = 0x9100_7100       // add x0, x8, #0x1c
    private static let movX1X20: UInt32 = 0xAA14_03E1           // mov x1, x20
    private static let movX2X27: UInt32 = 0xAA1B_03E2           // mov x2, x27

    // Shim instruction encodings (decoded behavior documented inline in buildShim).
    private static let andW8W25_0xFFFF: UInt32 = 0x1200_3F28    // and w8, w25, #0xffff
    private static let movW9_0xFF0C: UInt32 = 0x529F_E189       // mov w9, #0xff0c
    private static let cmpW8W9: UInt32 = 0x6B09_011F            // cmp w8, w9
    private static let andW8W24_0xFFFF: UInt32 = 0x1200_3F08    // and w8, w24, #0xffff
    private static let subW8W8_4: UInt32 = 0x5100_1108          // sub w8, w8, #4
    private static let cmpW8_4: UInt32 = 0x7100_111F            // cmp w8, #4
    private static let cmpW8_2: UInt32 = 0x7100_091F            // cmp w8, #2
    private static let cmpW27_100: UInt32 = 0x7101_937F         // cmp w27, #100 (0x64)
    private static let ldrbW9X20: UInt32 = 0x3940_0289          // ldrb w9, [x20]
    private static let cmpW9_2: UInt32 = 0x7100_093F            // cmp w9, #2
    private static let movW21_108: UInt32 = 0x5280_0D95         // mov w21, #108 (0x6c)
    private static let cmpW27_52: UInt32 = 0x7100_D37F          // cmp w27, #52 (0x34)
    private static let subW9W9_3: UInt32 = 0x5100_0D29          // sub w9, w9, #3
    private static let cmpW9_1: UInt32 = 0x7100_053F            // cmp w9, #1
    private static let movW21_60: UInt32 = 0x5280_0795          // mov w21, #60 (0x3c)

    private static let cmpW21W27: UInt32 = 0x6B1B_02BF          // cmp w21, w27
    private static let stpX29X30PreIdx: UInt32 = 0xA9BF_7BFD    // stp x29, x30, [sp, #-0x10]!
    private static let addX8X8X27: UInt32 = 0x8B1B_0108         // add x8, x8, x27
    private static let movzW9_0xBF80_LSL16: UInt32 = 0x52B7_F009 // movz w9, #0xbf80, lsl #16 (x9 = 0x00000000_bf800000)
    private static let sturX9X8_0x1C: UInt32 = 0xF801_C109      // stur x9, [x8, #0x1c]
    private static let ldpX29X30PostIdx: UInt32 = 0xA8C1_7BFD   // ldp x29, x30, [sp], #0x10

    private struct Sites {
        let prepareHook: UInt64
        let allocAdd: UInt64
        let memcpyHook: UInt64
        let memcpyTarget: UInt64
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

        let shim = try buildShim(cave: cave, memcpyTarget: sites.memcpyTarget, layout: layout)
        guard UInt64(shim.count) == Self.shimWordCount else {
            throw PatchfinderError.noCandidate(
                "internal error: expected \(Self.shimWordCount) shim words, built \(shim.count)"
            )
        }

        let prepareCave = cave
        let copyCave = cave + Self.prepareCaveWords * 4

        let prepareHookRepl = try Self.encodeDirectBranch(
            from: sites.prepareHook, to: prepareCave, link: true, layout: layout,
            description: "vendorDefinedEvent prepareHook -> prepareCave"
        )
        let memcpyHookOrig = try Self.encodeDirectBranch(
            from: sites.memcpyHook, to: sites.memcpyTarget, link: true, layout: layout,
            description: "vendorDefinedEvent original bl _memcpy"
        )
        let memcpyHookRepl = try Self.encodeDirectBranch(
            from: sites.memcpyHook, to: copyCave, link: true, layout: layout,
            description: "vendorDefinedEvent memcpyHook -> copyCave"
        )

        var records: [PatchRecord] = []
        records.reserveCapacity(Int(Self.shimWordCount) + 3)

        for (index, word) in shim.enumerated() {
            let off = cave + UInt64(index) * 4
            records.append(PatchRecord(
                id: "kernel.hybrid-devmotion.shim.\(index)",
                component: "kernelcache",
                offset: off,
                original: 0,
                replacement: word,
                summary: "AppleSPU devmotion 22H390->24B156 +8B padding shim word \(index)",
                evidence: [
                    "24B156 CoreMotion DSC.11 (fo=0x734060) & locationd (0x1bb9950) expect sizes (5, 108, 60, 60)",
                    "default trailing 8-byte sentinel 0x00000000_bf800000 matches DSC.11 fo=0x732270 & locationd 0x1bb3de0",
                ]
            ))
        }

        records.append(PatchRecord(
            id: "kernel.hybrid-devmotion.prepare-hook",
            component: "kernelcache",
            offset: sites.prepareHook,
            original: Self.movW27W21,
            replacement: prepareHookRepl,
            summary: "Preserve origLen in w27 and expand devmotion type 2 (100->108) and type 3/4 (52->60) length in w21",
            evidence: ["IOHIDEvent::vendorDefinedEvent stores w21 at [event->_data+0x18] and preserves w27 for memcpy"]
        ))
        records.append(PatchRecord(
            id: "kernel.hybrid-devmotion.alloc-size",
            component: "kernelcache",
            offset: sites.allocAdd,
            original: Self.addX1X27_0x1C,
            replacement: Self.addX1X21_0x1C,
            summary: "Allocate IOHIDEvent capacity for expanded length w21 + 0x1c instead of origLen w27 + 0x1c",
            evidence: ["ensures trailing 8-byte sentinel fits inside allocated event buffer (136 or 88 bytes)"]
        ))
        records.append(PatchRecord(
            id: "kernel.hybrid-devmotion.copy-and-pad-hook",
            component: "kernelcache",
            offset: sites.memcpyHook,
            original: memcpyHookOrig,
            replacement: memcpyHookRepl,
            summary: "Copy origLen bytes via _memcpy and append 8-byte sentinel 0x00000000_bf800000 when length expanded",
            evidence: ["fast-path tail-calls _memcpy when w21 == w27; devmotion path writes aligned 8-byte sentinel"]
        ))

        try validateStateConsistency(records: records, existingCave: sites.existingCave, in: image)
        return records
    }

    // MARK: - Anchor Discovery

    private func discoverSites(in image: BinaryImage, layout: MachOLayout) throws -> Sites {
        var matches: [UInt64] = []

        for range in layout.executableFileRanges {
            guard range.upperBound >= range.lowerBound + 0x50 else { continue }
            var cursor = (range.lowerBound + 3) & ~UInt64(3)
            let last = range.upperBound - 12
            while cursor <= last {
                if try image.readUInt32(at: cursor) == Self.strhW25X8_0x10,
                   try image.readUInt32(at: cursor + 4) == Self.strhW24X8_0x12,
                   try image.readUInt32(at: cursor + 8) == Self.stpW22W21X8_0x14
                {
                    matches.append(cursor)
                }
                cursor += 4
            }
        }

        guard matches.count == 1 else {
            throw PatchfinderError.noCandidate(
                "expected unique IOHIDEvent::vendorDefinedEvent anchor, found \(matches.count)"
            )
        }

        let anchor = matches[0]
        guard anchor >= 0x30, anchor + 0x1C <= UInt64(image.count) else {
            throw PatchfinderError.missingAnchor("IOHIDEvent::vendorDefinedEvent anchor out of bounds")
        }

        // Verify surrounding fixed instructions so broadened matches cannot pass.
        guard try image.readUInt32(at: anchor - 0x28) == Self.movX0X19,
              Self.decodeDirectBranch(try image.readUInt32(at: anchor - 0x24), at: anchor - 0x24, expectLink: true, layout: layout) != nil,
              Self.decodeTBZ(try image.readUInt32(at: anchor - 0x20), reg: 0, bit: 0, isNonZero: false) != nil,
              try image.readUInt32(at: anchor - 0x1C) == Self.ldrX8X19_0x10,
              try image.readUInt32(at: anchor - 0x18) == Self.movW9_1,
              try image.readUInt32(at: anchor - 0x14) == Self.movW10_2,
              try image.readUInt32(at: anchor - 0x10) == Self.strX10X19_0x40,
              try image.readUInt32(at: anchor - 0x0C) == Self.strX26X19_0x30,
              try image.readUInt32(at: anchor - 0x08) == Self.strW23X19_0x48,
              try image.readUInt32(at: anchor - 0x04) == Self.stpW9W23X8_0x4,
              try image.readUInt32(at: anchor + 0x0C) == Self.addX0X8_0x1C,
              try image.readUInt32(at: anchor + 0x10) == Self.movX1X20,
              try image.readUInt32(at: anchor + 0x14) == Self.movX2X27
        else {
            throw PatchfinderError.noCandidate("IOHIDEvent::vendorDefinedEvent context mismatch")
        }

        let prepareHook = anchor - 0x30
        let allocAdd = anchor - 0x2C
        let memcpyHook = anchor + 0x18

        let prepareWord = try image.readUInt32(at: prepareHook)
        let allocWord = try image.readUInt32(at: allocAdd)
        let memcpyWord = try image.readUInt32(at: memcpyHook)

        // Clean state: `mov w27, w21`, `add x1, x27, #0x1c`, `bl _memcpy`.
        if prepareWord == Self.movW27W21 {
            guard allocWord == Self.addX1X27_0x1C else {
                throw PatchfinderError.noCandidate("mixed devmotion state: clean prepare-hook with unexpected alloc-size")
            }
            guard let target = Self.decodeDirectBranch(memcpyWord, at: memcpyHook, expectLink: true, layout: layout),
                  layout.executableFileRanges.contains(where: { $0.contains(target) })
            else {
                throw PatchfinderError.missingAnchor("IOHIDEvent::vendorDefinedEvent _memcpy call target invalid")
            }
            return Sites(
                prepareHook: prepareHook,
                allocAdd: allocAdd,
                memcpyHook: memcpyHook,
                memcpyTarget: target,
                existingCave: nil
            )
        }

        // Patched state: `bl prepareCave`, `add x1, x21, #0x1c`, `bl copyCave`.
        guard let cave = Self.decodeDirectBranch(prepareWord, at: prepareHook, expectLink: true, layout: layout),
              cave + Self.shimWordCount * 4 <= UInt64(image.count),
              layout.executableFileRanges.contains(where: { $0.contains(cave) && $0.contains(cave + Self.shimWordCount * 4 - 4) })
        else {
            throw PatchfinderError.noCandidate("unexpected instruction at IOHIDEvent::vendorDefinedEvent prepare-hook")
        }
        guard allocWord == Self.addX1X21_0x1C else {
            throw PatchfinderError.noCandidate("mixed devmotion state: patched prepare-hook with unexpected alloc-size")
        }
        let expectedCopyCave = cave + Self.prepareCaveWords * 4
        guard let copyTarget = Self.decodeDirectBranch(memcpyWord, at: memcpyHook, expectLink: true, layout: layout),
              copyTarget == expectedCopyCave
        else {
            throw PatchfinderError.noCandidate("mixed devmotion state: copy-and-pad hook does not match prepare-hook cave")
        }

        // Recover `_memcpy` from both `b _memcpy` (word 31) and `bl _memcpy` (word 33) and verify agreement.
        let tailOff = expectedCopyCave + 2 * 4
        let callOff = expectedCopyCave + 4 * 4
        guard let tailTarget = Self.decodeDirectBranch(try image.readUInt32(at: tailOff), at: tailOff, expectLink: false, layout: layout),
              let callTarget = Self.decodeDirectBranch(try image.readUInt32(at: callOff), at: callOff, expectLink: true, layout: layout),
              tailTarget == callTarget,
              layout.executableFileRanges.contains(where: { $0.contains(tailTarget) })
        else {
            throw PatchfinderError.noCandidate("corrupt devmotion copyCave _memcpy branch targets")
        }

        return Sites(
            prepareHook: prepareHook,
            allocAdd: allocAdd,
            memcpyHook: memcpyHook,
            memcpyTarget: tailTarget,
            existingCave: cave
        )
    }

    // MARK: - Shim Assembly & Cave Selection

    private func buildShim(cave: UInt64, memcpyTarget: UInt64, layout: MachOLayout) throws -> [UInt32] {
        var words: [UInt32] = []
        words.reserveCapacity(Int(Self.shimWordCount))

        // Block 1: prepareCave (29 words)
        // Called via BL from `IOHIDEvent::vendorDefinedEvent` replacing `mov w27, w21`.
        // Preserves zero-extended origLen in x27 and x21. Expands w21 only when:
        //   - data (x20) != NULL
        //   - version (w22) == 0 (matches AppleSPU `mov w3, #0`)
        //   - (usagePage & 0xffff) == 0xff0c (kHIDPage_AppleVendorMotion)
        //   - (usage & 0xffff) in {4, 5, 7, 8} (matches AppleSPU devmotion group)
        //   - length == 100 && data[0] == 2 -> 108
        //   - length == 52  && data[0] in {3, 4} -> 60
        // Scratch registers w8/w9 are dead at the hook site (overwritten immediately
        // after `initWithCapacity`).
        let doneAddr = cave + 28 * 4
        let check52Addr = cave + 21 * 4

        words.append(Self.movW27W21)                                                        // 0: mov w27, w21
        words.append(Self.movW21W27)                                                        // 1: mov w21, w27 (zero-extend x21)
        words.append(Self.encodeCBZ(reg: 20, is64Bit: true, isNonZero: false, from: cave + 2 * 4, to: doneAddr)!) // 2: cbz x20, done
        words.append(Self.encodeCBZ(reg: 22, is64Bit: false, isNonZero: true, from: cave + 3 * 4, to: doneAddr)!) // 3: cbnz w22, done
        words.append(Self.andW8W25_0xFFFF)                                                  // 4: and w8, w25, #0xffff
        words.append(Self.movW9_0xFF0C)                                                     // 5: mov w9, #0xff0c
        words.append(Self.cmpW8W9)                                                          // 6: cmp w8, w9
        words.append(Self.encodeCondBranch(cond: 0x1, from: cave + 7 * 4, to: doneAddr)!)   // 7: b.ne done
        words.append(Self.andW8W24_0xFFFF)                                                  // 8: and w8, w24, #0xffff
        words.append(Self.subW8W8_4)                                                        // 9: sub w8, w8, #4
        words.append(Self.cmpW8_4)                                                          // 10: cmp w8, #4
        words.append(Self.encodeCondBranch(cond: 0x8, from: cave + 11 * 4, to: doneAddr)!)  // 11: b.hi done
        words.append(Self.cmpW8_2)                                                          // 12: cmp w8, #2
        words.append(Self.encodeCondBranch(cond: 0x0, from: cave + 13 * 4, to: doneAddr)!)  // 13: b.eq done (exclude usage 6)
        words.append(Self.cmpW27_100)                                                       // 14: cmp w27, #100
        words.append(Self.encodeCondBranch(cond: 0x1, from: cave + 15 * 4, to: check52Addr)!) // 15: b.ne check52
        words.append(Self.ldrbW9X20)                                                        // 16: ldrb w9, [x20]
        words.append(Self.cmpW9_2)                                                          // 17: cmp w9, #2
        words.append(Self.encodeCondBranch(cond: 0x1, from: cave + 18 * 4, to: doneAddr)!)  // 18: b.ne done
        words.append(Self.movW21_108)                                                       // 19: mov w21, #108
        words.append(ARM64.ret)                                                             // 20: ret
        words.append(Self.cmpW27_52)                                                        // 21: cmp w27, #52
        words.append(Self.encodeCondBranch(cond: 0x1, from: cave + 22 * 4, to: doneAddr)!)  // 22: b.ne done
        words.append(Self.ldrbW9X20)                                                        // 23: ldrb w9, [x20]
        words.append(Self.subW9W9_3)                                                        // 24: sub w9, w9, #3
        words.append(Self.cmpW9_1)                                                          // 25: cmp w9, #1
        words.append(Self.encodeCondBranch(cond: 0x8, from: cave + 26 * 4, to: doneAddr)!)  // 26: b.hi done
        words.append(Self.movW21_60)                                                        // 27: mov w21, #60
        words.append(ARM64.ret)                                                             // 28: ret

        // Block 2: copyCave (11 words)
        // Called via BL from `IOHIDEvent::vendorDefinedEvent` replacing `bl _memcpy`.
        // Fast path (w21 == w27): tail-branch directly to `_memcpy` (±128 MB range).
        // Expanded path (w21 == w27 + 8): save frame/LR (16-byte aligned SP), call
        // `_memcpy`, reload `event->_data` from callee-saved x19, and write the
        // 8-byte sentinel `0x00000000_bf800000` at `event->_data + x27 + 0x1c`
        // (8-byte aligned: 100+28=128=0x80 and 52+28=80=0x50; fits inside the
        // allocated 136-byte or 88-byte buffer).
        let copyBase = cave + Self.prepareCaveWords * 4
        let slowAddr = copyBase + 3 * 4
        let tailMemcpy = try Self.encodeDirectBranch(
            from: copyBase + 2 * 4, to: memcpyTarget, link: false, layout: layout,
            description: "copyCave tail-branch _memcpy"
        )
        let callMemcpy = try Self.encodeDirectBranch(
            from: copyBase + 4 * 4, to: memcpyTarget, link: true, layout: layout,
            description: "copyCave call _memcpy"
        )

        words.append(Self.cmpW21W27)                                                        // 29: cmp w21, w27
        words.append(Self.encodeCondBranch(cond: 0x1, from: copyBase + 1 * 4, to: slowAddr)!) // 30: b.ne slow
        words.append(tailMemcpy)                                                            // 31: b _memcpy
        words.append(Self.stpX29X30PreIdx)                                                  // 32: stp x29, x30, [sp, #-0x10]!
        words.append(callMemcpy)                                                            // 33: bl _memcpy
        words.append(Self.ldrX8X19_0x10)                                                    // 34: ldr x8, [x19, #0x10]
        words.append(Self.addX8X8X27)                                                       // 35: add x8, x8, x27
        words.append(Self.movzW9_0xBF80_LSL16)                                              // 36: movz w9, #0xbf80, lsl #16
        words.append(Self.sturX9X8_0x1C)                                                    // 37: stur x9, [x8, #0x1c]
        words.append(Self.ldpX29X30PostIdx)                                                 // 38: ldp x29, x30, [sp], #0x10
        words.append(ARM64.ret)                                                             // 39: ret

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
            let copyCave = cave + Self.prepareCaveWords * 4
            if (try? buildShim(cave: cave, memcpyTarget: sites.memcpyTarget, layout: layout)) != nil,
               (try? Self.encodeDirectBranch(from: sites.prepareHook, to: cave, link: true, layout: layout, description: "p")) != nil,
               (try? Self.encodeDirectBranch(from: sites.memcpyHook, to: copyCave, link: true, layout: layout, description: "c")) != nil
            {
                return cave
            }
        }
        throw PatchfinderError.noCandidate("reachable padding cave for hybrid devmotion +8B shim")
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
                "mixed devmotion patch state (existingCave=\(existingCave.map { String(format: "0x%llx", $0) } ?? "nil"))"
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

    private static func decodeTBZ(_ word: UInt32, reg: UInt32, bit: UInt32, isNonZero: Bool) -> UInt32? {
        let op: UInt32 = isNonZero ? 0x3700_0000 : 0x3600_0000
        let b5 = (bit >> 5) & 0x1
        let b40 = bit & 0x1F
        let mask: UInt32 = 0xFF00_001F | (0x1F << 19)
        let expect: UInt32 = op | (b5 << 31) | (b40 << 19) | (reg & 0x1F)
        guard (word & mask) == expect else { return nil }
        return word
    }

    private static func encodeCondBranch(cond: UInt32, from: UInt64, to: UInt64) -> UInt32? {
        let delta = Int64(bitPattern: to) - Int64(bitPattern: from)
        guard delta.isMultiple(of: 4) else { return nil }
        let words = delta / 4
        guard words >= -(1 << 18), words < (1 << 18) else { return nil }
        return 0x5400_0000 | (UInt32(truncatingIfNeeded: words) & 0x7_FFFF) << 5 | (cond & 0xF)
    }

    private static func encodeCBZ(reg: UInt32, is64Bit: Bool, isNonZero: Bool, from: UInt64, to: UInt64) -> UInt32? {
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
