import Foundation

/// Bridges the `24B156` `libPPM` `admissionCheckOfValuePPM` (`ApplePPMUserClient`
/// selector `12` / `0xc`) ABI on `22H390` hybrid boots.
///
/// On `iPhone11,6` (`d331pap`) running `24B156` userland on the `22H390` kernel,
/// `wifid` (`-[WiFiBatteryManager initWithContext:]`) falls back to `libPPM`
/// because `[CPMSAgent isCPMSSupported]` is `NO`. Every other selector used by
/// `24B156` `libPPM.dylib` (`0xa`, `0xd`, `0xe`, `0xf`, `0x11`, `0x17`) still
/// matches `22H390` `AppleT8020PPM`, while selector `12` drifted:
/// - `22H390`: `si=2, stri=0, so=1, stro=0` (`{clientId, level} -> {granted}`).
/// - `24B156`: `si=1, stri=0x11, so=0, stro=0x11` (`scalarIn[0] == 0` selects
///   legacy `libPPM` mode; `inBuf[0]` = `u8 clientId`, `inBuf[1..2]` = `0`,
///   `*(u32*)(inBuf+3)` = `level`; `*(u32*)(outBuf+3)` = `granted`).
///   When `scalarIn[0] != 0`, `24B156` enters CPMS mode (`inBuf[1]` = timescale
///   count `1..3`), which this shim rejects with `kIOReturnUnsupported`.
///
/// Because `sMethods[12].function` is a PAC-signed chained-fixup entry, this
/// resolver leaves `sMethods` untouched and hooks `ApplePPMUserClient::externalMethod`
/// at `mov w8, #0x18` (immediately after `cbz x2`). Matching legacy `libPPM`
/// selector-12 calls are translated into a stack `IOExternalMethodArguments` and
/// forwarded to `22H390`'s genuine `sMethods[12].function` so real
/// `AppleT8020PPM` admission policy is preserved with no fabricated budgets.
/// All non-matching selectors and shapes replay `mov w8, #0x18` and resume
/// stock dispatch untouched.
///
/// Cave lives in `com.apple.kernel.__TEXT_EXEC,__text` (`headSlackWords = 1856`,
/// `maxTotalWords = 96`, `tailReserveWords = 1402`, between
/// `KernelHybridWorkloopFlagResolver` and `KernelHybridIOSurfaceResolver`).
public struct KernelHybridPPMResolver: Sendable {
    public static let name = "kernel-hybrid-ppm"

    private static let ppmKextID = "com.apple.driver.AppleT8020PPM"
    private static let admissionSelector: UInt32 = 12
    private static let dispatchEntrySize: UInt64 = 0x18
    private static let maxClientID: UInt32 = 0x13
    private static let libPPMBufferSize: UInt32 = 0x11
    private static let kIOReturnBadArgument: UInt32 = 0xE000_02C2
    private static let kIOReturnUnsupported: UInt32 = 0xE000_02C7

    /// Original instruction at the hook site (`mov w8, #0x18`).
    private static let hookOriginalWord: UInt32 = 0x5280_0308

    /// Fixed prefix before the hook site inside `ApplePPMUserClient::externalMethod`:
    /// `cmp w1, #0x28; b.ls +0xc; add w19, w19, #0xb; b epilogue; cbz x2, log_null`.
    private static let anchorPrefixWords: [UInt32] = [
        0x7100_A03F, // cmp w1, #0x28
        0x5400_0069, // b.ls #0xc
        0x1100_2E73, // add w19, w19, #0xb
    ]
    private static let anchorCbzX2Word: UInt32 = 0xB400_02E2 // cbz x2, log_null

    /// Fixed instructions following the hook site (with `adrp`/`add` decoded semantically):
    /// `umull x8, w1, w8; adrp x9, page; add x9, x9, off; add x3, x9, x8; cmp x4, #0; csel x4, x0, x4, eq`.
    private static let anchorUmullWord: UInt32 = 0x9BA8_7C28
    private static let anchorTailWords: [UInt32] = [
        0x8B08_0123, // add x3, x9, x8
        0xF100_009F, // cmp x4, #0
        0x9A84_0004, // csel x4, x0, x4, eq
    ]

    /// Signed epilogue expected at the `b epilogue` target in `externalMethod`.
    private static let expectedEpilogueWords: [UInt32] = [
        0xAA13_03E0, // mov x0, x19
        0xA942_7BFD, // ldp x29, x30, [sp, #0x20]
        0xA941_4FF4, // ldp x20, x19, [sp, #0x10]
        0x9100_C3FF, // add sp, sp, #0x30
        0xD65F_0FFF, // retab
    ]

    /// Guarded arg-load sequence inside `22H390` `sMethods[12].function` (`+0x24`).
    private static let expectedWrapperPrologue: UInt32 = 0xD503_237F // pacibsp
    private static let expectedWrapperArgLoads: [UInt32] = [
        0xF940_1268, // ldr x8, [x19, #0x20] (args->scalarInput)
        0x3940_0101, // ldrb w1, [x8]         (clientId)
        0xB940_0902, // ldr w2, [x8, #8]      (level)
        0xF940_2663, // ldr x3, [x19, #0x48]  (args->scalarOutput)
    ]

    static let headSlackWords: UInt64 = 1856
    static let maxTotalWords: UInt64 = 96
    static let tailReserveWords: UInt64 = 1402

    public init() {}

    public func resolve(in image: BinaryImage) throws -> [PatchRecord] {
        let layout = try MachOLayout(image: image)
        let rootTextVMAddr = try PPMSupport.rootTextVMAddr(in: image)
        let ppmText = try PPMSupport.filesetTextSectionRanges(bundleID: Self.ppmKextID, in: image)
        let kernelText = try PPMSupport.kernelTextSectionRanges(in: image, layout: layout)

        let site = try locateExternalMethodSite(
            in: image,
            layout: layout,
            ppmText: ppmText,
            rootTextVMAddr: rootTextVMAddr
        )

        let hookWord = try image.readUInt32(at: site.hookFileOffset)
        let caveVA: UInt64
        let caveFileOffset: UInt64
        if hookWord == Self.hookOriginalWord {
            caveVA = try PPMSupport.resolvePaddingCave(
                hookVA: site.hookVA,
                resumeVA: site.resumeVA,
                epilogueVA: site.epilogueVA,
                wrapperVA: site.wrapperVA,
                in: image,
                layout: layout,
                ranges: kernelText
            )
            guard let offset = layout.fileOffset(forVirtualAddress: caveVA) else {
                throw PatchfinderError.noCandidate("missing file offset for AppleT8020PPM shim cave")
            }
            caveFileOffset = offset
        } else if let target = ARM64.directBranchTarget(instruction: hookWord, at: site.hookVA),
                  let offset = layout.fileOffset(forVirtualAddress: target) {
            caveVA = target
            caveFileOffset = offset
        } else {
            throw PatchfinderError.noCandidate("unexpected ApplePPMUserClient::externalMethod hook word: \(hookWord.hex)")
        }

        let shimWords = try PPMSupport.buildShim(
            caveVA: caveVA,
            wrapperVA: site.wrapperVA,
            epilogueVA: site.epilogueVA,
            resumeVA: site.resumeVA
        )
        guard UInt64(shimWords.count) <= Self.maxTotalWords else {
            throw PatchfinderError.invalidFixture("AppleT8020PPM shim exceeds max cave words: \(shimWords.count)")
        }
        for (index, expected) in shimWords.enumerated() {
            let actual = try image.readUInt32(at: caveFileOffset + UInt64(index * 4))
            guard actual == 0 || actual == expected else {
                throw PatchfinderError.noCandidate(
                    "hybrid PPM cave word \(index) mismatch: \(actual.hex) != 0/\(expected.hex)"
                )
            }
        }

        let hookBranch = try PPMSupport.encodeBranchVA(
            from: site.hookVA,
            to: caveVA,
            link: false,
            label: "ApplePPMUserClient::externalMethod -> hybrid PPM shim"
        )

        var records: [PatchRecord] = []
        records.reserveCapacity(shimWords.count + 1)
        for (index, word) in shimWords.enumerated() {
            var le = word.littleEndian
            let replacement = withUnsafeBytes(of: &le) { Data($0) }
            records.append(PatchRecord(
                id: "kernel.hybrid-ppm.shim.\(index)",
                component: "kernelcache",
                offset: caveFileOffset + UInt64(index * 4),
                originalBytes: Data(count: 4),
                replacementBytes: replacement,
                summary: "Install guarded AppleT8020PPM selector-12 bridge shim word \(index)/\(shimWords.count).",
                evidence: [
                    "Translates 24B156 libPPM sel 12 (si=1, stri=0x11, so=0, stro=0x11, scalarIn[0]==0) to 22H390 (si=2, so=1)",
                    "Calls genuine 22H390 sMethods[12] wrapper at \(site.wrapperVA.hex); rejects CPMS scalarIn[0]!=0 with \(Self.kIOReturnUnsupported.hex)",
                    "Cave in com.apple.kernel __TEXT_EXEC,__text (headSlack=\(Self.headSlackWords), tailReserve=\(Self.tailReserveWords))",
                ]
            ))
        }
        records.append(PatchRecord(
            id: "kernel.hybrid-ppm.external-method-hook",
            component: "kernelcache",
            offset: site.hookFileOffset,
            original: Self.hookOriginalWord,
            replacement: hookBranch,
            summary: "Hook ApplePPMUserClient::externalMethod to bridge 24B156 libPPM selector 12 onto 22H390 ABI.",
            evidence: [
                "Unique ApplePPMUserClient::externalMethod anchor at \(site.hookVA.hex) (sMethods table \(site.tableVA.hex))",
                "Non-matching selectors and shapes replay mov w8, #0x18 and resume at \(site.resumeVA.hex)",
                "Preserves PAC-signed sMethods[12] table entry unchanged",
            ]
        ))
        return records
    }

    private struct ExternalMethodSite {
        let hookFileOffset: UInt64
        let hookVA: UInt64
        let resumeVA: UInt64
        let epilogueVA: UInt64
        let tableVA: UInt64
        let wrapperVA: UInt64
    }

    private func locateExternalMethodSite(
        in image: BinaryImage,
        layout: MachOLayout,
        ppmText: [Range<UInt64>],
        rootTextVMAddr: UInt64
    ) throws -> ExternalMethodSite {
        let anchorBytes: UInt64 = 12 * 4
        var hits: [ExternalMethodSite] = []
        for range in ppmText {
            let end = min(range.upperBound, UInt64(image.count))
            guard end >= range.lowerBound + anchorBytes else { continue }
            var cursor = (range.lowerBound + 3) & ~UInt64(3)
            while cursor + anchorBytes <= end {
                defer { cursor += 4 }
                guard try image.readUInt32(at: cursor) == Self.anchorPrefixWords[0],
                      try image.readUInt32(at: cursor + 4) == Self.anchorPrefixWords[1],
                      try image.readUInt32(at: cursor + 8) == Self.anchorPrefixWords[2],
                      try image.readUInt32(at: cursor + 16) == Self.anchorCbzX2Word,
                      try image.readUInt32(at: cursor + 24) == Self.anchorUmullWord,
                      try image.readUInt32(at: cursor + 36) == Self.anchorTailWords[0],
                      try image.readUInt32(at: cursor + 40) == Self.anchorTailWords[1],
                      try image.readUInt32(at: cursor + 44) == Self.anchorTailWords[2]
                else { continue }

                let hookOffset = cursor + 20
                guard let anchorVA = layout.virtualAddress(forFileOffset: cursor),
                      let hookVA = layout.virtualAddress(forFileOffset: hookOffset),
                      let resumeVA = layout.virtualAddress(forFileOffset: cursor + 24)
                else { continue }

                let hookWord = try image.readUInt32(at: hookOffset)
                guard hookWord == Self.hookOriginalWord
                        || ARM64.directBranchTarget(instruction: hookWord, at: hookVA) != nil
                else { continue }

                let bEpilogue = try image.readUInt32(at: cursor + 12)
                guard let epilogueVA = ARM64.directBranchTarget(instruction: bEpilogue, at: anchorVA + 12),
                      let epilogueOffset = layout.fileOffset(forVirtualAddress: epilogueVA)
                else { continue }
                var epilogueOK = true
                for (i, expected) in Self.expectedEpilogueWords.enumerated() {
                    if try image.readUInt32(at: epilogueOffset + UInt64(i * 4)) != expected {
                        epilogueOK = false
                        break
                    }
                }
                guard epilogueOK else { continue }

                let adrpWord = try image.readUInt32(at: cursor + 28)
                let addWord = try image.readUInt32(at: cursor + 32)
                guard let page = PPMSupport.decodeADRP(instruction: adrpWord, at: anchorVA + 28, expectedRd: 9),
                      let pageOff = PPMSupport.decodeAddImm12(instruction: addWord, expectedRd: 9, expectedRn: 9)
                else { continue }

                let tableVA = page &+ pageOff
                let entryVA = tableVA &+ UInt64(Self.admissionSelector) * Self.dispatchEntrySize
                guard let entryOffset = layout.fileOffset(forVirtualAddress: entryVA),
                      entryOffset + Self.dispatchEntrySize <= UInt64(image.count)
                else { continue }

                let fnRaw = try image.readUInt64(at: entryOffset)
                let si = try image.readUInt32(at: entryOffset + 8)
                let stri = try image.readUInt32(at: entryOffset + 12)
                let so = try image.readUInt32(at: entryOffset + 16)
                let stro = try image.readUInt32(at: entryOffset + 20)
                // Require authenticated rebase pointer (bit 63 set) and exact 22H390 selector-12 counts.
                guard (fnRaw >> 63) == 1, si == 2, stri == 0, so == 1, stro == 0 else { continue }

                let wrapperVA = rootTextVMAddr &+ (fnRaw & 0xFFFF_FFFF)
                guard let wrapperOffset = layout.fileOffset(forVirtualAddress: wrapperVA),
                      ppmText.contains(where: { $0.contains(wrapperOffset) }),
                      try image.readUInt32(at: wrapperOffset) == Self.expectedWrapperPrologue
                else { continue }

                var loadsOK = true
                for (i, expected) in Self.expectedWrapperArgLoads.enumerated() {
                    if try image.readUInt32(at: wrapperOffset + 0x24 + UInt64(i * 4)) != expected {
                        loadsOK = false
                        break
                    }
                }
                guard loadsOK else { continue }

                hits.append(ExternalMethodSite(
                    hookFileOffset: hookOffset,
                    hookVA: hookVA,
                    resumeVA: resumeVA,
                    epilogueVA: epilogueVA,
                    tableVA: tableVA,
                    wrapperVA: wrapperVA
                ))
            }
        }
        guard hits.count == 1, let hit = hits.first else {
            if hits.isEmpty {
                throw PatchfinderError.noCandidate("ApplePPMUserClient::externalMethod selector-12 anchor")
            }
            throw PatchfinderError.ambiguousCandidate(
                "ApplePPMUserClient::externalMethod selector-12 anchor",
                offsets: hits.map(\.hookFileOffset)
            )
        }
        return hit
    }
}

// MARK: - Shim emission and Mach-O helpers

private enum PPMSupport {
    static func buildShim(
        caveVA: UInt64,
        wrapperVA: UInt64,
        epilogueVA: UInt64,
        resumeVA: UInt64
    ) throws -> [UInt32] {
        var words: [UInt32] = []
        var labels: [String: Int] = [:]
        var fixups: [(idx: Int, kind: String, target: String, reg: UInt32)] = []

        func emit(_ w: UInt32) { words.append(w) }
        func mark(_ name: String) { labels[name] = words.count }
        func fix(_ kind: String, _ target: String, reg: UInt32 = 0) {
            fixups.append((words.count, kind, target, reg))
            words.append(0)
        }

        // Fast passthrough checks; clobber only caller-saved x8..x12.
        emit(0x7100_303F) // cmp w1, #12
        fix("b.ne", "passthrough")
        emit(encLdrW(8, 2, 0x28)) // scalarInputCount
        emit(0x7100_051F) // cmp w8, #1
        fix("b.ne", "passthrough")
        emit(encLdrW(8, 2, 0x38)) // structureInputSize
        emit(0x7100_451F) // cmp w8, #0x11
        fix("b.ne", "passthrough")
        emit(encLdrW(8, 2, 0x50)) // scalarOutputCount
        fix("cbnzW", "passthrough", reg: 8)
        emit(encLdrW(8, 2, 0x60)) // structureOutputSize
        emit(0x7100_451F) // cmp w8, #0x11
        fix("b.ne", "passthrough")
        emit(encLdrX(8, 2, 0x40)) // structureInputDescriptor must be NULL
        fix("cbnzX", "passthrough", reg: 8)
        emit(encLdrX(8, 2, 0x68)) // structureOutputDescriptor must be NULL
        fix("cbnzX", "passthrough", reg: 8)
        emit(encLdrX(9, 2, 0x20)) // scalarInput
        fix("cbzX", "passthrough", reg: 9)
        emit(encLdrX(10, 2, 0x30)) // structureInput
        fix("cbzX", "passthrough", reg: 10)
        emit(encLdrX(11, 2, 0x58)) // structureOutput
        fix("cbzX", "passthrough", reg: 11)

        // Reject 24B156 CPMS mode (scalarInput[0] != 0) and out-of-range client IDs.
        emit(encLdrX(8, 9, 0)) // scalarInput[0]
        fix("cbnzX", "ret_unsupported", reg: 8)
        emit(0x3940_014C) // ldrb w12, [x10] (clientId; zero-extended to x12)
        emit(0x7100_4D9F) // cmp w12, #0x13
        fix("b.hi", "ret_badarg")
        // libPPM24 leaves inBuf[1..2] = 0 and encodes LE uint32 level at inBuf + 3.
        emit(0xB840_3148) // ldur w8, [x10, #3] (level; zero-extended to x8)

        // Frame (0xB0, 16B-aligned):
        //   [sp + 0x00 .. 0x7F]: IOExternalMethodArguments
        //   [sp + 0x80 .. 0x8F]: uint64_t sIn[2] = { clientId, level }
        //   [sp + 0x90 .. 0x97]: uint64_t sOut[1] = { 0 }
        //   [sp + 0xA0 .. 0xAF]: saved x20, x21
        emit(0xD102_C3FF) // sub sp, sp, #0xB0
        emit(0xA90A_57F4) // stp x20, x21, [sp, #0xA0]
        emit(0xAA0A_03F4) // mov x20, x10 (structIn)
        emit(0xAA0B_03F5) // mov x21, x11 (structOut)

        for offset in stride(from: 0, to: 0x80, by: 0x10) {
            emit(0xA900_7FFF | (UInt32(offset / 8) << 15)) // stp xzr, xzr, [sp, #offset]
        }

        emit(0xA908_23EC) // stp x12, x8, [sp, #0x80]
        emit(0xF900_4BFF) // str xzr, [sp, #0x90]
        emit(0x9102_03E9) // add x9, sp, #0x80
        emit(0x5280_004A) // movz w10, #2
        emit(0xF900_13E9) // str x9, [sp, #0x20]   (args.scalarInput)
        emit(0xB900_2BEA) // str w10, [sp, #0x28]  (args.scalarInputCount)
        emit(0x9102_43E9) // add x9, sp, #0x90
        emit(0x5280_002A) // movz w10, #1
        emit(0xF900_27E9) // str x9, [sp, #0x48]   (args.scalarOutput)
        emit(0xB900_53EA) // str w10, [sp, #0x50]  (args.scalarOutputCount)

        // Call genuine 22H390 sMethods[12](target = x4 ?: x0, reference = NULL, args = sp).
        emit(0xF100_009F) // cmp x4, #0
        emit(0x9A84_0000) // csel x0, x0, x4, eq
        emit(0xD280_0001) // mov x1, #0
        emit(0x9100_03E2) // mov x2, sp
        emit(try encodeBranchVA(
            from: caveVA + UInt64(words.count * 4),
            to: wrapperVA,
            link: true,
            label: "hybrid PPM shim -> sMethods[12]"
        ))

        // Copy 17 B structIn -> structOut and overwrite +3 with granted level only on kIOReturnSuccess.
        fix("cbnzW", "done_copy", reg: 0)
        emit(0xA940_2688) // ldp x8, x9, [x20]
        emit(0x3940_428A) // ldrb w10, [x20, #16]
        emit(0xA900_26A8) // stp x8, x9, [x21]
        emit(0x3900_42AA) // strb w10, [x21, #16]
        emit(0xB940_93E8) // ldr w8, [sp, #0x90]
        emit(0xB800_32A8) // stur w8, [x21, #3]

        mark("done_copy")
        emit(0x2A00_03F3) // mov w19, w0
        emit(0xA94A_57F4) // ldp x20, x21, [sp, #0xA0]
        emit(0x9102_C3FF) // add sp, sp, #0xB0
        emit(try encodeBranchVA(
            from: caveVA + UInt64(words.count * 4),
            to: epilogueVA,
            link: false,
            label: "hybrid PPM shim -> externalMethod epilogue"
        ))

        mark("ret_unsupported")
        emit(0x5280_58F3) // movz w19, #0x02C7
        emit(0x72BC_0013) // movk w19, #0xE000, lsl #16
        emit(try encodeBranchVA(
            from: caveVA + UInt64(words.count * 4),
            to: epilogueVA,
            link: false,
            label: "hybrid PPM unsupported -> externalMethod epilogue"
        ))

        mark("ret_badarg")
        emit(0x5280_5853) // movz w19, #0x02C2
        emit(0x72BC_0013) // movk w19, #0xE000, lsl #16
        emit(try encodeBranchVA(
            from: caveVA + UInt64(words.count * 4),
            to: epilogueVA,
            link: false,
            label: "hybrid PPM badarg -> externalMethod epilogue"
        ))

        mark("passthrough")
        emit(0x5280_0308) // displaced: mov w8, #0x18
        emit(try encodeBranchVA(
            from: caveVA + UInt64(words.count * 4),
            to: resumeVA,
            link: false,
            label: "hybrid PPM passthrough -> externalMethod resume"
        ))

        for fx in fixups {
            let fromVA = caveVA + UInt64(fx.idx * 4)
            guard let targetIdx = labels[fx.target] else {
                throw PatchfinderError.invalidFixture("missing label \(fx.target)")
            }
            let toVA = caveVA + UInt64(targetIdx * 4)
            switch fx.kind {
            case "b.ne":
                words[fx.idx] = try encodeBCond(from: fromVA, to: toVA, cond: 1)
            case "b.hi":
                words[fx.idx] = try encodeBCond(from: fromVA, to: toVA, cond: 8)
            case "cbzX":
                words[fx.idx] = try encodeCBZ(from: fromVA, to: toVA, rt: fx.reg, is64: true, isNZ: false)
            case "cbnzX":
                words[fx.idx] = try encodeCBZ(from: fromVA, to: toVA, rt: fx.reg, is64: true, isNZ: true)
            case "cbnzW":
                words[fx.idx] = try encodeCBZ(from: fromVA, to: toVA, rt: fx.reg, is64: false, isNZ: true)
            default:
                throw PatchfinderError.invalidFixture("unknown fixup \(fx.kind)")
            }
        }
        return words
    }

    static func resolvePaddingCave(
        hookVA: UInt64,
        resumeVA: UInt64,
        epilogueVA: UInt64,
        wrapperVA: UInt64,
        in image: BinaryImage,
        layout: MachOLayout,
        ranges: [Range<UInt64>]
    ) throws -> UInt64 {
        let minWords = KernelHybridPPMResolver.headSlackWords
            + KernelHybridPPMResolver.maxTotalWords
            + KernelHybridPPMResolver.tailReserveWords
        var candidates: [(offset: UInt64, words: UInt64)] = []
        for range in ranges {
            var cursor = (range.lowerBound + 3) & ~UInt64(3)
            while cursor + 4 <= range.upperBound {
                if try image.readUInt32(at: cursor) == 0 {
                    let start = cursor
                    var count: UInt64 = 0
                    while cursor + 4 <= range.upperBound, try image.readUInt32(at: cursor) == 0 {
                        count += 1
                        cursor += 4
                    }
                    if count >= minWords, start > range.lowerBound {
                        candidates.append((start, count))
                    }
                } else {
                    cursor += 4
                }
            }
        }
        candidates.sort { $0.words == $1.words ? $0.offset < $1.offset : $0.words > $1.words }
        for candidate in candidates {
            let caveOffset = candidate.offset + KernelHybridPPMResolver.headSlackWords * 4
            guard let caveVA = layout.virtualAddress(forFileOffset: caveOffset) else { continue }
            let caveEnd = caveOffset + KernelHybridPPMResolver.maxTotalWords * 4
            guard caveEnd <= candidate.offset + candidate.words * 4,
                  caveEnd <= UInt64(image.count)
            else { continue }
            let ok = (try? encodeBranchVA(from: hookVA, to: caveVA, link: false, label: "h")) != nil
                && (try? encodeBranchVA(from: caveVA + 55 * 4, to: wrapperVA, link: true, label: "w")) != nil
                && (try? encodeBranchVA(from: caveVA + 66 * 4, to: epilogueVA, link: false, label: "e")) != nil
                && (try? encodeBranchVA(from: caveVA + 74 * 4, to: resumeVA, link: false, label: "r")) != nil
            if ok { return caveVA }
        }
        throw PatchfinderError.noCandidate("reachable main-kernel zero cave for hybrid PPM shim")
    }

    static func encodeBranchVA(from: UInt64, to: UInt64, link: Bool, label: String) throws -> UInt32 {
        guard let word = ARM64.encodeDirectBranch(link: link, instructionOffset: from, target: to) else {
            throw PatchfinderError.noCandidate("branch out of range for \(label): \(from.hex) -> \(to.hex)")
        }
        return word
    }

    private static func encLdrW(_ rt: UInt32, _ rn: UInt32, _ offset: UInt32) -> UInt32 {
        precondition(offset % 4 == 0 && offset <= 16380)
        return 0xB940_0000 | ((offset / 4) << 10) | ((rn & 0x1F) << 5) | (rt & 0x1F)
    }

    private static func encLdrX(_ rt: UInt32, _ rn: UInt32, _ offset: UInt32) -> UInt32 {
        precondition(offset % 8 == 0 && offset <= 32760)
        return 0xF940_0000 | ((offset / 8) << 10) | ((rn & 0x1F) << 5) | (rt & 0x1F)
    }

    private static func encodeBCond(from: UInt64, to: UInt64, cond: UInt32) throws -> UInt32 {
        let diff = Int64(bitPattern: to &- from)
        guard diff % 4 == 0, diff >= -(1 << 20), diff < (1 << 20) else {
            throw PatchfinderError.noCandidate("b.cond out of range: \(from.hex) -> \(to.hex)")
        }
        let imm19 = UInt32(truncatingIfNeeded: diff >> 2) & 0x7FFFF
        return 0x5400_0000 | (imm19 << 5) | (cond & 0xF)
    }

    private static func encodeCBZ(from: UInt64, to: UInt64, rt: UInt32, is64: Bool, isNZ: Bool) throws -> UInt32 {
        let diff = Int64(bitPattern: to &- from)
        guard diff % 4 == 0, diff >= -(1 << 20), diff < (1 << 20) else {
            throw PatchfinderError.noCandidate("cbz/cbnz out of range: \(from.hex) -> \(to.hex)")
        }
        let sf: UInt32 = is64 ? (1 << 31) : 0
        let op: UInt32 = isNZ ? (1 << 24) : 0
        let imm19 = UInt32(truncatingIfNeeded: diff >> 2) & 0x7FFFF
        return sf | 0x3400_0000 | op | (imm19 << 5) | (rt & 0x1F)
    }

    static func decodeADRP(instruction word: UInt32, at pc: UInt64, expectedRd: UInt32) -> UInt64? {
        guard (word & 0x9F00_0000) == 0x9000_0000, (word & 0x1F) == expectedRd else { return nil }
        let immlo = Int64((word >> 29) & 0x3)
        let immhi = Int64((word >> 5) & 0x7FFFF)
        var imm = (immhi << 2) | immlo
        if (imm & (1 << 20)) != 0 { imm -= (1 << 21) }
        let pageBase = pc & ~UInt64(0xFFF)
        return UInt64(bitPattern: Int64(bitPattern: pageBase) &+ (imm << 12))
    }

    static func decodeAddImm12(instruction word: UInt32, expectedRd: UInt32, expectedRn: UInt32) -> UInt64? {
        guard (word & 0xFFC0_0000) == 0x9100_0000,
              (word & 0x1F) == expectedRd,
              ((word >> 5) & 0x1F) == expectedRn
        else { return nil }
        let shift = ((word >> 22) & 1) == 1 ? 12 : 0
        return UInt64((word >> 10) & 0xFFF) << shift
    }

    static func rootTextVMAddr(in image: BinaryImage) throws -> UInt64 {
        guard UInt64(image.count) >= 32 else {
            throw PatchfinderError.invalidFixture("image too small for Mach-O header")
        }
        let commandCount = Int(try image.readUInt32(at: 16))
        var commandOffset: UInt64 = 32
        for _ in 0..<commandCount {
            guard commandOffset + 8 <= UInt64(image.count) else { break }
            let cmd = try image.readUInt32(at: commandOffset)
            let cmdSize = UInt64(try image.readUInt32(at: commandOffset + 4))
            guard cmdSize >= 8, commandOffset + cmdSize <= UInt64(image.count) else { break }
            if cmd == 0x19, cmdSize >= 72,
               try readFixedString(at: commandOffset + 8, maxLen: 16, in: image) == "__TEXT" {
                return try image.readUInt64(at: commandOffset + 24)
            }
            commandOffset += cmdSize
        }
        throw PatchfinderError.noCandidate("root __TEXT segment vmaddr")
    }

    static func filesetTextSectionRanges(bundleID: String, in image: BinaryImage) throws -> [Range<UInt64>] {
        let entryOff = try findFilesetEntryOffset(bundleID: bundleID, in: image)
        return try textSectionRanges(machOHeaderOffset: entryOff, bundleID: bundleID, in: image)
    }

    static func kernelTextSectionRanges(in image: BinaryImage, layout: MachOLayout) throws -> [Range<UInt64>] {
        guard let kernelHeader = try? findFilesetEntryOffset(bundleID: "com.apple.kernel", in: image) else {
            return layout.executableFileRanges
        }
        return try textSectionRanges(machOHeaderOffset: kernelHeader, bundleID: "com.apple.kernel", in: image)
    }

    private static func textSectionRanges(
        machOHeaderOffset entryOff: UInt64,
        bundleID: String,
        in image: BinaryImage
    ) throws -> [Range<UInt64>] {
        let commandCount = try image.readUInt32(at: entryOff + 16)
        var commandOffset = entryOff + 32
        var ranges: [Range<UInt64>] = []
        for _ in 0..<commandCount {
            guard commandOffset + 8 <= UInt64(image.count) else { break }
            let cmd = try image.readUInt32(at: commandOffset)
            let cmdSize = UInt64(try image.readUInt32(at: commandOffset + 4))
            guard cmdSize >= 8, commandOffset + cmdSize <= UInt64(image.count) else { break }
            if cmd == 0x19, cmdSize >= 72,
               try readFixedString(at: commandOffset + 8, maxLen: 16, in: image) == "__TEXT_EXEC" {
                let sectionCount = try image.readUInt32(at: commandOffset + 64)
                var sectionOffset = commandOffset + 72
                for _ in 0..<sectionCount {
                    guard sectionOffset + 80 <= commandOffset + cmdSize else { break }
                    let sectionName = try readFixedString(at: sectionOffset, maxLen: 16, in: image)
                    let size = try image.readUInt64(at: sectionOffset + 40)
                    let fileOffset = UInt64(try image.readUInt32(at: sectionOffset + 48))
                    if sectionName == "__text", size > 0, fileOffset + size <= UInt64(image.count) {
                        ranges.append(fileOffset..<(fileOffset + size))
                    }
                    sectionOffset += 80
                }
            }
            commandOffset += cmdSize
        }
        guard !ranges.isEmpty else {
            throw PatchfinderError.noCandidate("missing __TEXT_EXEC,__text in \(bundleID)")
        }
        return ranges
    }

    private static func findFilesetEntryOffset(bundleID: String, in image: BinaryImage) throws -> UInt64 {
        guard UInt64(image.count) >= 32 else {
            throw PatchfinderError.invalidFixture("image too small for Mach-O header")
        }
        let commandCount = Int(try image.readUInt32(at: 16))
        var commandOffset: UInt64 = 32
        var hits: [UInt64] = []
        for _ in 0..<commandCount {
            guard commandOffset + 8 <= UInt64(image.count) else { break }
            let cmd = try image.readUInt32(at: commandOffset)
            let cmdSize = UInt64(try image.readUInt32(at: commandOffset + 4))
            guard cmdSize >= 8, commandOffset + cmdSize <= UInt64(image.count) else { break }
            if cmd == 0x8000_0035, cmdSize >= 28 {
                let fileOffset = try image.readUInt64(at: commandOffset + 16)
                let nameOffset = UInt64(try image.readUInt32(at: commandOffset + 24))
                if nameOffset < cmdSize {
                    let raw = try image.bytes(at: commandOffset + nameOffset, count: Int(cmdSize - nameOffset))
                    if String(decoding: raw.prefix { $0 != 0 }, as: UTF8.self) == bundleID {
                        hits.append(fileOffset)
                    }
                }
            }
            commandOffset += cmdSize
        }
        guard hits.count == 1, let hit = hits.first else {
            if hits.isEmpty { throw PatchfinderError.noCandidate("LC_FILESET_ENTRY \(bundleID)") }
            throw PatchfinderError.ambiguousCandidate("LC_FILESET_ENTRY \(bundleID)", offsets: hits)
        }
        return hit
    }

    private static func readFixedString(at offset: UInt64, maxLen: Int, in image: BinaryImage) throws -> String {
        let bytes = try image.bytes(at: offset, count: maxLen)
        return String(decoding: bytes.prefix { $0 != 0 }, as: UTF8.self)
    }
}
