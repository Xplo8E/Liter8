import Foundation

/// Relaxes `CCSetPropertiesValidate` inside `22H390` `com.apple.driver.corecapture`
/// so iOS 27 (`24B156`) `CoreCaptureDriverKit` property dictionaries carrying
/// `"UnifiedPolicy"` succeed instead of returning `kIOReturnError`.
///
/// ## Observed `22H390` vs `24B156` Binary Evidence
/// - In `24B156` `CoreCaptureDriverKit` (`CCPipe::initWithOwnerNameCapacity` at
///   `0x180a8dd28` in DriverKit DSC), `CCIOService::CCSetProperties` sends a
///   19-key `CCLogPipe` dictionary containing the new iOS 27 key `"UnifiedPolicy"`.
/// - In `22H390` `com.apple.driver.corecapture` (`CCSetPropertiesValidate`,
///   `CCIOServiceValidatorInit`), `CCLogPipe`'s allowlist contains only 18 keys
///   (`mov w2, #0x12`) and omits `"UnifiedPolicy"`.
/// - `CCSetPropertiesValidate` runs two loops over the caller dictionary:
///   1. **Allowlist presence loop:** Looks up each caller key in the 18-key
///      `OSDictionary` allowlist (`vtable[0x130]`). When `getObject` returns
///      `NULL` (`cbz x0, <invalidKeyBlock>`), it logs
///      `"%s:%d Invalid Key in Dictionary"` / `"Invalid key:|%s|"` and returns
///      error (`-0x1fffffff`) without calling `CCPipe::CCSetProperties_Impl`
///      payload parsing.
///   2. **Per-value validation loop:** Calls `CCSetPropertiesValidateCCObject`
///      (`vtable[0xc0]`) for each entry, tallying failed keys (`wFail += !w0`),
///      and returns `0xe00002bc` (`kIOReturnError`) via `cbz wFail, <success>`.
/// - Because `CCSetProperties_Impl` (`0xfffffff00a10ea80`) only reads the keys it
///   recognizes and safely ignores unrecognized keys, failing on `"UnifiedPolicy"`
///   causes `CCLogPipe::withOwnerNameCapacity` to return `NULL`. In `24B156`
///   `AppleBCMWLAN.dext` (`AppleBCMWLANLogger::initWithDriverAndOptions + 464`
///   and `AppleBCMWLANBusInterface::initDebug`), `NULL` `fLogger` triggers an
///   immediate `EXC_BAD_ACCESS` (`ldr x16, [x0]` at `0x1001d92d8`) and fails
///   Wi-Fi probe (`en0` missing) plus `AppleOLYHAL` `HWIdentifiers` publishing.
///
/// ## Semantic Resolution Strategy (Zero Hardcoded Offsets)
/// 1. Fail closed if `"UnifiedPolicy\0"` already exists in the kernel image.
/// 2. Uniquely locate `CCSetPropertiesValidate` via `ADRP+ADD` cross-references
///    to `"CCSetPropertiesValidate\0"`, `"CCSetPropertiesValidateCCObject\0"`, and
///    `"%s Dictionary has %d entries [%d succeeded %d failed]\n\0"`.
/// 3. In Loop 1, retarget the allowlist-lookup `cbz x0, <errTarget>` onto
///    `<loopHead>` (`cbz x0, <loopHead>`) so missing forward-compat keys skip the
///    allowlist error while preserving `CCIOServiceObjType` checks (`5001..5003`)
///    and blocked-key (`kOSBooleanTrue`) enforcement.
/// 4. In Loop 2, rewrite the `cbz wFail, <successTarget>` error guard into an
///    unconditional `b <successTarget>` (`kIOReturnSuccess`) after
///    `OSCollectionIterator` release so `CCSetPropertiesValidate` returns `0`.
public struct KernelHybridCoreCaptureResolver: Sendable {
    public static let name = "kernel-hybrid-corecapture"

    private static let allowUnknownAllowlistKeyID = "kernel.hybrid-corecapture.allow-unknown-allowlist-key"
    private static let acceptUnvalidatedKeyCountID = "kernel.hybrid-corecapture.accept-unvalidated-key-count"

    private static let validateFuncName = "CCSetPropertiesValidate"
    private static let validateObjectFuncName = "CCSetPropertiesValidateCCObject"
    private static let summaryLogFormat = "%s Dictionary has %d entries [%d succeeded %d failed]\n"
    private static let unsupportedKeyName = "UnifiedPolicy"

    private static let ldrVtable130: UInt32 = 0xD280_2611   // mov x17, #0x130
    private static let ldrVtable80PAC: UInt32 = 0xF848_0E08 // ldr x8, [x16, #0x80]!
    private static let ldrVtable80PlainMask: UInt32 = 0xFFC0_0000
    private static let ldrVtable80PlainBase: UInt32 = 0xF940_4000 // ldr xN, [xM, #0x80]

    public init() {}

    public func resolve(in image: BinaryImage) throws -> [PatchRecord] {
        let layout = try MachOLayout(image: image)
        guard !layout.executableFileRanges.isEmpty else {
            throw PatchfinderError.missingAnchor("executable text ranges")
        }

        guard image.findAll(utf8: Self.unsupportedKeyName, nulTerminated: true).isEmpty else {
            throw PatchfinderError.noCandidate(
                "kernel already contains CoreCapture \(Self.unsupportedKeyName)"
            )
        }

        let function = try locateCCSetPropertiesValidate(in: image, layout: layout)
        let loop1Site = try locateLoop1AllowlistBranch(
            in: image,
            function: function
        )
        let loop2Site = try locateLoop2FailureBranch(
            in: image,
            function: function,
            afterOffset: loop1Site.cbzBoolOffset
        )

        let loop1Record = PatchRecord(
            id: Self.allowUnknownAllowlistKeyID,
            component: "kernelcache",
            offset: loop1Site.cbzMissingOffset,
            original: loop1Site.originalWord,
            replacement: loop1Site.replacementWord,
            summary: "Skip missing allowlist key rejection in CCSetPropertiesValidate Loop 1",
            evidence: [
                "function=CCSetPropertiesValidate(\(function.start.hex)..\(function.end.hex))",
                "loopHead=\(loop1Site.loopHead.hex)",
                "errTarget=\(loop1Site.errTarget.hex)",
                "cbzMissing=\(loop1Site.cbzMissingOffset.hex)",
            ]
        )

        let loop2Record = PatchRecord(
            id: Self.acceptUnvalidatedKeyCountID,
            component: "kernelcache",
            offset: loop2Site.branchOffset,
            original: loop2Site.originalWord,
            replacement: loop2Site.replacementWord,
            summary: "Return kIOReturnSuccess for forward-compat key validation count in CCSetPropertiesValidate Loop 2",
            evidence: [
                "function=CCSetPropertiesValidate(\(function.start.hex)..\(function.end.hex))",
                "failReg=w\(loop2Site.failReg)",
                "successTarget=\(loop2Site.successTarget.hex)",
                "branch=\(loop2Site.branchOffset.hex)",
            ]
        )

        return [loop1Record, loop2Record]
    }

    // MARK: - Function & Site Location

    private struct ValidateFunction {
        let start: UInt64
        let end: UInt64
        let objValidateXrefOffset: UInt64
        let summaryXrefAddOffset: UInt64
        let summaryXrefAdrpOffset: UInt64
    }

    private struct Loop1Site {
        let loopHead: UInt64
        let cbzMissingOffset: UInt64
        let cbzBoolOffset: UInt64
        let errTarget: UInt64
        let originalWord: UInt32
        let replacementWord: UInt32
    }

    private struct Loop2Site {
        let branchOffset: UInt64
        let successTarget: UInt64
        let failReg: UInt32
        let originalWord: UInt32
        let replacementWord: UInt32
    }

    private func locateCCSetPropertiesValidate(
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> ValidateFunction {
        let validateRefs = try allAdrpAddXrefs(
            forCString: Self.validateFuncName,
            in: image,
            layout: layout
        )
        let objRefs = try allAdrpAddXrefs(
            forCString: Self.validateObjectFuncName,
            in: image,
            layout: layout
        )
        let summaryRefs = try allAdrpAddXrefs(
            forCString: Self.summaryLogFormat,
            in: image,
            layout: layout
        )

        struct FunctionSpan: Hashable {
            let start: UInt64
            let end: UInt64
        }

        func span(for offset: UInt64) -> FunctionSpan? {
            guard let start = ARM64.functionStart(beforeOrAt: offset, in: image, layout: layout, limit: 0x2000) else {
                return nil
            }
            let end = ARM64.nextFunctionStart(after: start, in: image, layout: layout, limit: 0x2000)
            guard start <= offset, offset < end else { return nil }
            return FunctionSpan(start: start, end: end)
        }

        var validateBySpan: [FunctionSpan: [ADRPAddReference]] = [:]
        for ref in validateRefs {
            if let s = span(for: ref.adrpOffset) {
                validateBySpan[s, default: []].append(ref)
            }
        }

        var objBySpan: [FunctionSpan: [ADRPAddReference]] = [:]
        for ref in objRefs {
            if let s = span(for: ref.adrpOffset) {
                objBySpan[s, default: []].append(ref)
            }
        }

        var summaryBySpan: [FunctionSpan: [ADRPAddReference]] = [:]
        for ref in summaryRefs {
            if let s = span(for: ref.adrpOffset) {
                summaryBySpan[s, default: []].append(ref)
            }
        }

        let matchingSpans = validateBySpan.keys.filter {
            objBySpan[$0] != nil && summaryBySpan[$0] != nil
        }.sorted { $0.start < $1.start }

        guard !matchingSpans.isEmpty else {
            throw PatchfinderError.noCandidate(
                "no function references all CoreCapture CCSetPropertiesValidate anchors"
            )
        }
        guard matchingSpans.count == 1, let chosen = matchingSpans.first else {
            throw PatchfinderError.ambiguousCandidate(
                Self.name,
                offsets: matchingSpans.map(\.start)
            )
        }

        guard let objList = objBySpan[chosen], let summaryList = summaryBySpan[chosen] else {
            throw PatchfinderError.noCandidate("missing anchor xref inside CCSetPropertiesValidate")
        }
        guard objList.count == 1, let objRef = objList.first else {
            throw PatchfinderError.ambiguousCandidate(
                "CCSetPropertiesValidateCCObject xref",
                offsets: objList.map(\.adrpOffset)
            )
        }
        guard summaryList.count == 1, let summaryRef = summaryList.first else {
            throw PatchfinderError.ambiguousCandidate(
                "CCSetPropertiesValidate summary xref",
                offsets: summaryList.map(\.adrpOffset)
            )
        }

        return ValidateFunction(
            start: chosen.start,
            end: chosen.end,
            objValidateXrefOffset: objRef.adrpOffset,
            summaryXrefAddOffset: summaryRef.addOffset,
            summaryXrefAdrpOffset: summaryRef.adrpOffset
        )
    }

    private func allAdrpAddXrefs(
        forCString string: String,
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> [ADRPAddReference] {
        let stringOffsets = image.findAll(utf8: string, nulTerminated: true)
        guard !stringOffsets.isEmpty else {
            throw PatchfinderError.missingAnchor("string \(string)")
        }
        var refs: [ADRPAddReference] = []
        for offset in stringOffsets where layout.virtualAddress(forFileOffset: offset) != nil {
            refs.append(contentsOf: try layout.adrpAddReferences(toFileOffset: offset))
        }
        guard !refs.isEmpty else {
            throw PatchfinderError.missingAnchor("xref to string \(string)")
        }
        return refs
    }

    private func locateLoop1AllowlistBranch(
        in image: BinaryImage,
        function: ValidateFunction
    ) throws -> Loop1Site {
        var candidates: [Loop1Site] = []
        var cursor = function.start
        let searchLimit = min(function.objValidateXrefOffset, function.end)

        while cursor + 4 <= searchLimit {
            let word = try image.readUInt32(at: cursor)
            // Backward `cbz w0, loopHead` ending Loop 1's OSBoolean check.
            if (word & 0xFF00_001F) == 0x3400_0000,
               let loopHead = ARM64.conditionalTarget(instruction: word, at: cursor),
               loopHead >= function.start,
               loopHead < cursor,
               cursor - loopHead <= 0x100
            {
                let errTarget = cursor + 4
                if errTarget < function.objValidateXrefOffset,
                   function.objValidateXrefOffset - errTarget <= 0x60,
                   try hasVtable80CallBefore(offset: cursor, within: 10, in: image),
                   try hasLoopHeadKeyFetch(at: loopHead, before: cursor, in: image),
                   let cbzMissingOffset = try findUniqueMissingKeyCBZ(
                       between: loopHead,
                       and: cursor,
                       errTarget: errTarget,
                       in: image
                   )
                {
                    guard let originalWord = ARM64.encodeCompareBranch(
                        like: 0xB400_0000,
                        at: cbzMissingOffset,
                        target: errTarget
                    ),
                          let replacementWord = ARM64.encodeCompareBranch(
                              like: 0xB400_0000,
                              at: cbzMissingOffset,
                              target: loopHead
                          )
                    else {
                        throw PatchfinderError.noCandidate("Loop 1 CBZ displacement out of range")
                    }

                    let actual = try image.readUInt32(at: cbzMissingOffset)
                    if actual == originalWord || actual == replacementWord {
                        candidates.append(Loop1Site(
                            loopHead: loopHead,
                            cbzMissingOffset: cbzMissingOffset,
                            cbzBoolOffset: cursor,
                            errTarget: errTarget,
                            originalWord: originalWord,
                            replacementWord: replacementWord
                        ))
                    }
                }
            }
            cursor += 4
        }

        guard !candidates.isEmpty else {
            throw PatchfinderError.noCandidate("CCSetPropertiesValidate Loop 1 allowlist branch")
        }
        guard candidates.count == 1, let chosen = candidates.first else {
            throw PatchfinderError.ambiguousCandidate(
                Self.allowUnknownAllowlistKeyID,
                offsets: candidates.map(\.cbzMissingOffset)
            )
        }
        return chosen
    }

    private func hasVtable80CallBefore(
        offset: UInt64,
        within instructions: UInt64,
        in image: BinaryImage
    ) throws -> Bool {
        let floor = offset >= instructions * 4 ? offset - instructions * 4 : 0
        var scan = offset - 4
        while scan >= floor {
            let w = try image.readUInt32(at: scan)
            if w == Self.ldrVtable80PAC || (w & Self.ldrVtable80PlainMask) == Self.ldrVtable80PlainBase {
                return true
            }
            if scan < 4 { break }
            scan -= 4
        }
        return false
    }

    private func hasLoopHeadKeyFetch(
        at loopHead: UInt64,
        before cbzBoolOffset: UInt64,
        in image: BinaryImage
    ) throws -> Bool {
        // Loop 1 begins by fetching the next OSSymbol* key (mov xKey, x0; cbz x0, done)
        // and looking up the key in the allowlist OSDictionary via vtable offset 0x130.
        var hasKeyDoneBranch = false
        var hasVtable130Load = false
        var scan = loopHead
        while scan + 8 <= cbzBoolOffset {
            let w = try image.readUInt32(at: scan)
            let wNext = try image.readUInt32(at: scan + 4)
            if (w & 0xFFFF_FFE0) == 0xAA00_03E0, (wNext & 0xFF00_001F) == 0xB400_0000 {
                hasKeyDoneBranch = true
            }
            if w == Self.ldrVtable130 || (w & 0xFFC0_0000) == 0xF940_9800 {
                // `mov x17, #0x130` (PAC vtable call) or `ldr xN, [xM, #0x130]`
                hasVtable130Load = true
            }
            scan += 4
        }
        return hasKeyDoneBranch && hasVtable130Load
    }

    private func findUniqueMissingKeyCBZ(
        between loopHead: UInt64,
        and cbzBoolOffset: UInt64,
        errTarget: UInt64,
        in image: BinaryImage
    ) throws -> UInt64? {
        var matches: [UInt64] = []
        var scan = loopHead + 8
        while scan + 8 <= cbzBoolOffset {
            let prev = try image.readUInt32(at: scan - 4)
            let curr = try image.readUInt32(at: scan)
            // After `allowlist->getObject(key)` and `safeMetaCast(..., OSBoolean)` (`bl`),
            // `cbz x0, <target>` targets either `errTarget` (clean) or `loopHead` (patched).
            if ARM64.branchLinkTarget(instruction: prev, at: scan - 4) != nil,
               (curr & 0xFF00_001F) == 0xB400_0000,
               let target = ARM64.conditionalTarget(instruction: curr, at: scan),
               target == errTarget || target == loopHead
            {
                matches.append(scan)
            }
            scan += 4
        }
        guard matches.count == 1 else { return nil }
        return matches[0]
    }

    private func locateLoop2FailureBranch(
        in image: BinaryImage,
        function: ValidateFunction,
        afterOffset: UInt64
    ) throws -> Loop2Site {
        guard function.summaryXrefAdrpOffset > afterOffset,
              function.summaryXrefAdrpOffset < function.end
        else {
            throw PatchfinderError.noCandidate("summary log outside CCSetPropertiesValidate tail")
        }

        // 1. Recover the failure-count register `wFail` from Loop 2's tally:
        //    `eor wTmp, w0, #1` immediately followed by `add wFail, wFail, wTmp`.
        let failReg = try findLoop2FailureCounterRegister(
            in: image,
            from: afterOffset,
            to: function.summaryXrefAdrpOffset
        )

        // 2. Directly after the summary IOLog `bl`, locate the error return block:
        //    `mov wRet, #0x2bc; movk wRet, #0xe000, lsl #16; b <retMerge>; mov wRet, #0`
        let successTarget = try findLoop2SuccessTarget(
            in: image,
            from: function.summaryXrefAddOffset + 4,
            limit: min(function.summaryXrefAddOffset + 0x40, function.end)
        )

        // 3. Scan backwards just before `summaryXrefAdrpOffset` for the unique
        //    `cbz wFail, successTarget` (clean) or `b successTarget` (patched).
        var candidates: [Loop2Site] = []
        let floor = function.summaryXrefAdrpOffset >= 12 * 4
            ? max(afterOffset, function.summaryXrefAdrpOffset - 12 * 4)
            : afterOffset
        var scan = function.summaryXrefAdrpOffset
        while scan >= floor + 4 {
            let candidateOffset = scan - 4
            guard let originalWord = ARM64.encodeCompareBranch(
                like: 0x3400_0000 | failReg,
                at: candidateOffset,
                target: successTarget
            ),
                  let replacementWord = ARM64.encodeDirectBranch(
                      link: false,
                      instructionOffset: candidateOffset,
                      target: successTarget
                  )
            else {
                scan -= 4
                continue
            }

            let actual = try image.readUInt32(at: candidateOffset)
            if actual == originalWord || actual == replacementWord {
                candidates.append(Loop2Site(
                    branchOffset: candidateOffset,
                    successTarget: successTarget,
                    failReg: failReg,
                    originalWord: originalWord,
                    replacementWord: replacementWord
                ))
            }
            scan -= 4
        }

        guard !candidates.isEmpty else {
            throw PatchfinderError.noCandidate("CCSetPropertiesValidate Loop 2 error guard branch")
        }
        guard candidates.count == 1, let chosen = candidates.first else {
            throw PatchfinderError.ambiguousCandidate(
                Self.acceptUnvalidatedKeyCountID,
                offsets: candidates.map(\.branchOffset)
            )
        }
        return chosen
    }

    private func findLoop2FailureCounterRegister(
        in image: BinaryImage,
        from start: UInt64,
        to end: UInt64
    ) throws -> UInt32 {
        var regs: [UInt32] = []
        var scan = start
        while scan + 8 <= end {
            let w0 = try image.readUInt32(at: scan)
            let w1 = try image.readUInt32(at: scan + 4)
            // `eor wTmp, w0, #1` -> `0x5200_0000 | regTmp`
            if (w0 & 0xFFFF_FFE0) == 0x5200_0000 {
                let regTmp = w0 & 0x1F
                // `add wFail, wFail, wTmp` -> `0x0B00_0000 | (regTmp << 16) | (regFail << 5) | regFail`
                if (w1 & 0xFFE0_FC00) == 0x0B00_0000,
                   ((w1 >> 16) & 0x1F) == regTmp
                {
                    let rd = w1 & 0x1F
                    let rn = (w1 >> 5) & 0x1F
                    if rd == rn, rd < 31 {
                        regs.append(rd)
                    }
                }
            }
            scan += 4
        }

        guard !regs.isEmpty else {
            throw PatchfinderError.noCandidate("CCSetPropertiesValidate Loop 2 failure counter")
        }
        guard Set(regs).count == 1, let failReg = regs.first else {
            throw PatchfinderError.ambiguousCandidate("Loop 2 failure counter register", offsets: [])
        }
        return failReg
    }

    private func findLoop2SuccessTarget(
        in image: BinaryImage,
        from start: UInt64,
        limit: UInt64
    ) throws -> UInt64 {
        var blOffset: UInt64?
        var scan = start
        while scan + 4 <= limit {
            let w = try image.readUInt32(at: scan)
            if ARM64.branchLinkTarget(instruction: w, at: scan) != nil {
                blOffset = scan
                break
            }
            scan += 4
        }
        guard let logCall = blOffset else {
            throw PatchfinderError.noCandidate("CCSetPropertiesValidate summary IOLog call")
        }

        var targets: [UInt64] = []
        var pos = logCall + 4
        let windowEnd = min(logCall + 24, limit)
        while pos + 16 <= windowEnd {
            let w0 = try image.readUInt32(at: pos)
            let w1 = try image.readUInt32(at: pos + 4)
            let w2 = try image.readUInt32(at: pos + 8)
            let w3 = try image.readUInt32(at: pos + 12)

            // `mov wRet, #0x2bc` (0x52805780 | regRet)
            if (w0 & 0xFFFF_FFE0) == 0x5280_5780 {
                let regRet = w0 & 0x1F
                // `movk wRet, #0xe000, lsl #16` (0x72bc0000 | regRet)
                // `b <epilogue>`
                // `mov wRet, #0` (0x52800000 | regRet)
                if w1 == (0x72BC_0000 | regRet),
                   ARM64.directBranchTarget(instruction: w2, at: pos + 8) != nil,
                   w3 == (0x5280_0000 | regRet)
                {
                    targets.append(pos + 12)
                }
            }
            pos += 4
        }

        guard !targets.isEmpty else {
            throw PatchfinderError.noCandidate("CCSetPropertiesValidate kIOReturnError/success epilogue")
        }
        guard targets.count == 1, let target = targets.first else {
            throw PatchfinderError.ambiguousCandidate("Loop 2 success epilogue", offsets: targets)
        }
        return target
    }
}
