import Foundation

/// Semantically resolves the hybrid-userland Seatbelt compatibility patches for
/// `com.apple.security.sandbox` on `22H390` (`xnu-11417`) when paired with an
/// iOS 27 (`24A446`/`24B156`) userland.
///
/// Why three surgical patches instead of stubbing `mpc_ops` slots or mutating
/// existing `boot-sep` resolvers:
/// 1. iOS 27 inserts 13 Seatbelt operations starting at index 2 (209 vs 198
///    ops on `22H390`), shifting almost every compiled profile operation ID.
///    All `Sandbox` policy decision entry points route to the single central
///    evaluator `eval` (`xnu-11417` calls it from 61 sites directly and 111
///    sites via its context wrapper, plus `syscall_check_sandbox`,
///    `iokit_iofilter`, and `mpo_cred_label_update_execve`). Redirecting `eval`'s
///    post-cred-check `CBZ W0, body` branch to its native `MOV Xres, #0;
///    B cleanup` return tail causes every Seatbelt check to return `SB_ALLOW`
///    (`0`) while preserving `eval_ctx` cred validation and cleanup (`eval_ctx`
///    deallocation), and remaining completely disjoint from
///    `KernelSandboxCompatibilityResolver` and all `mac_policy_conf` /
///    label-lifecycle hooks.
/// 2. Compiled profiles unpack XNU syscall/Mach-trap/MIG/fcntl filter masks
///    by indexing `op_table` with fixed `22H390` op IDs (`0x99`, `0x9a`, `0x9b`,
///    `0xa4`). On an iOS 27 profile those IDs resolve to shifted operations,
///    which can both fail profile loading (`"failed to populate syscall masks"`)
///    and install corrupt syscall filter masks before `eval` runs. Redirecting
///    `sb_unpack_syscall_masks` right after it zeroes the stack slot and first
///    mask field directly to its own `MOV W0, #0; B epilogue` tail keeps
///    all syscall mask pointers cleared on zero-allocated profiles and
///    returns success cleanly.
/// 3. iOS 27 (`24B156`) removed the kernel-to-`containermanagerd` Mach upcall
///    (`HOST_CONTAINERD_PORT`), so `24B156` userspace never registers special
///    port `25`. Inside `mpo_cred_label_update_execve`, `22H390` `Sandbox.kext`
///    still invokes `container_upcall(cred, &ctx)` for binaries with a named
///    profile and container entitlements, fails (`0x4a`), and kills 31+ system
///    daemons with `OS_REASON_EXEC` (`9 / 0x8`). Replacing that `BL` call site
///    with `MOV W0, #0` (`0x5280_0000`) immediately before `CBZ W0` flows into
///    `sandbox_apply` while preserving `check_container_entitlements`, the
///    `cs_identity != NULL` guard, and all PAC/BTI landing pads.
public struct KernelHybridSandboxResolver: Sendable {
    public static let name = "kernel-hybrid-sandbox"

    public init() {}

    public func resolve(in image: BinaryImage) throws -> [PatchRecord] {
        let layout = try MachOLayout(image: image)
        let evalPatch = try resolveEvalAllowPatch(in: image, layout: layout)
        let syscallMasksPatch = try resolveSkipSyscallMasksPatch(in: image, layout: layout)
        let containerUpcallPatch = try resolveSkipContainerUpcallPatch(in: image, layout: layout)
        return [evalPatch, syscallMasksPatch, containerUpcallPatch]
    }

    // MARK: - Central Seatbelt evaluator (`eval`)

    private struct EvalCandidate {
        let functionEntry: UInt64
        let cbzOffset: UInt64
        let originalWord: UInt32
        let replacementWord: UInt32
        let stockBodyTarget: UInt64
        let allowTail: UInt64
    }

    private func resolveEvalAllowPatch(
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> PatchRecord {
        let hookTargets = try sandboxHookTargets(in: image, layout: layout)
        let candidates = try collectReachableCallees(
            from: hookTargets,
            in: image,
            layout: layout
        )

        var matches: [EvalCandidate] = []
        for entry in candidates {
            if let match = try matchEvalFunction(at: entry, in: image, layout: layout) {
                matches.append(match)
            }
        }

        guard let evalMatch = matches.only else {
            if matches.isEmpty {
                throw PatchfinderError.noCandidate("Sandbox central eval")
            }
            throw PatchfinderError.ambiguousCandidate(
                "Sandbox central eval",
                offsets: matches.map(\.functionEntry)
            )
        }

        return PatchRecord(
            id: "kernel.hybrid-sandbox.eval-allow",
            component: "kernelcache",
            offset: evalMatch.cbzOffset,
            original: evalMatch.originalWord,
            replacement: evalMatch.replacementWord,
            summary: "Redirect Seatbelt eval success path to native SB_ALLOW cleanup return",
            evidence: [
                "mac_policy_conf -> mpc_ops -> reachable eval @ \(evalMatch.functionEntry.hex)",
                "stock body @ \(evalMatch.stockBodyTarget.hex) -> allow tail @ \(evalMatch.allowTail.hex)",
            ]
        )
    }

    private func sandboxHookTargets(
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> [UInt64] {
        let sandboxStrings = image.findAll(utf8: "Sandbox", nulTerminated: true)
        guard !sandboxStrings.isEmpty else {
            throw PatchfinderError.missingAnchor("Sandbox")
        }
        let descriptionStrings = image.findAll(
            utf8: "Seatbelt sandbox policy",
            nulTerminated: true
        )
        guard !descriptionStrings.isEmpty else {
            throw PatchfinderError.missingAnchor("Seatbelt sandbox policy")
        }

        let sandboxSet = Set(sandboxStrings)
        let descriptionSet = Set(descriptionStrings)
        let dataRanges = layout.segments.filter { !$0.isExecutable }.map(\.fileRange)
        let scanRanges = dataRanges.isEmpty ? [UInt64(0)..<UInt64(image.count)] : dataRanges

        var policyCandidates: [UInt64] = []
        for range in scanRanges {
            var cursor = (range.lowerBound + 7) & ~UInt64(7)
            let limit = min(range.upperBound, UInt64(image.count))
            while cursor + 40 <= limit {
                let nameRaw = try image.readUInt64(at: cursor)
                let descRaw = try image.readUInt64(at: cursor + 8)
                if let nameOffset = resolvePointer(nameRaw, in: image, layout: layout),
                   let descOffset = resolvePointer(descRaw, in: image, layout: layout),
                   sandboxSet.contains(nameOffset),
                   descriptionSet.contains(descOffset)
                {
                    policyCandidates.append(cursor)
                }
                cursor += 8
            }
        }

        guard let policy = policyCandidates.only else {
            if policyCandidates.isEmpty {
                throw PatchfinderError.noCandidate("Sandbox mac_policy_conf")
            }
            throw PatchfinderError.ambiguousCandidate(
                "Sandbox mac_policy_conf",
                offsets: policyCandidates
            )
        }

        let mpcOpsRaw = try image.readUInt64(at: policy + 0x20)
        guard let mpcOps = resolvePointer(mpcOpsRaw, in: image, layout: layout),
              mpcOps.isMultiple(of: 8),
              let tableSegment = scanRanges.first(where: { $0.contains(mpcOps) })
        else {
            throw PatchfinderError.invalidFixture("Sandbox mpc_ops pointer is invalid")
        }

        let maxTableSlots = 512
        let slotLimit = min(tableSegment.upperBound, mpcOps + UInt64(maxTableSlots * 8))
        var hooks: [UInt64] = []
        var slot = mpcOps
        while slot + 8 <= slotLimit {
            let raw = try image.readUInt64(at: slot)
            slot += 8
            guard raw != 0 else { continue }

            // `mac_policy_ops` sits adjacent to other `__const` structs
            // (e.g., flag words like `0x1`). Terminate cleanly at the first
            // populated slot that no longer targets executable entry code.
            guard let target = resolvePointer(raw, in: image, layout: layout),
                  target.isMultiple(of: 4),
                  executableRange(containing: target, in: layout) != nil,
                  try hasValidCodeEntry(at: target, in: image)
            else {
                break
            }
            hooks.append(target)
        }

        guard !hooks.isEmpty else {
            throw PatchfinderError.noCandidate("Sandbox mpc_ops hooks")
        }
        return hooks
    }

    private func collectReachableCallees(
        from hooks: [UInt64],
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> [UInt64] {
        var hop1: Set<UInt64> = []
        for hook in Set(hooks) {
            hop1.formUnion(try directCallees(from: hook, maxInstructions: 256, in: image, layout: layout))
        }
        var reachable = hop1
        for callee in hop1 {
            reachable.formUnion(try directCallees(from: callee, maxInstructions: 96, in: image, layout: layout))
        }
        return reachable.sorted()
    }

    private func directCallees(
        from entry: UInt64,
        maxInstructions: Int,
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> Set<UInt64> {
        guard let execRange = executableRange(containing: entry, in: layout) else {
            return []
        }
        var callees: Set<UInt64> = []
        let prologue = ARM64.stubStart(atEntry: entry, in: image)
        var farthestBranchTarget = prologue
        let scanLimit = min(execRange.upperBound, entry + UInt64(maxInstructions * 4))
        var cursor = prologue

        while cursor + 4 <= scanLimit {
            let word = try image.readUInt32(at: cursor)
            if cursor > prologue && (word == ARM64.btiC || (word == ARM64.pacibsp && cursor > farthestBranchTarget)) {
                break
            }
            if let branchTarget = ARM64.anyConditionalTarget(instruction: word, at: cursor)
                ?? ARM64.directBranchTarget(instruction: word, at: cursor),
               branchTarget >= entry,
               branchTarget < scanLimit
            {
                farthestBranchTarget = max(farthestBranchTarget, branchTarget)
            }
            if let callTarget = ARM64.branchLinkTarget(instruction: word, at: cursor),
               callTarget.isMultiple(of: 4),
               executableRange(containing: callTarget, in: layout) != nil
            {
                callees.insert(callTarget)
            }
            if ARM64.isReturn(word) && cursor >= farthestBranchTarget {
                break
            }
            cursor += 4
        }
        return callees
    }

    private func matchEvalFunction(
        at entry: UInt64,
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> EvalCandidate? {
        guard let execRange = executableRange(containing: entry, in: layout) else {
            return nil
        }
        let prologue = ARM64.stubStart(atEntry: entry, in: image)
        guard prologue + 20 <= execRange.upperBound,
              try image.readUInt32(at: prologue) == ARM64.pacibsp
        else {
            return nil
        }

        // Scan prologue/cred-check window for:
        //   mov x<ctxReg>, x2
        //   bl  <credCheck>
        //   [optional str w0, ...]
        //   cbz w0, <bodyTarget>
        let preambleEnd = min(execRange.upperBound, prologue + 28 * 4)
        var ctxReg: Int?
        var cbzOffset: UInt64?
        var cursor = prologue + 4
        while cursor + 4 <= preambleEnd {
            let word = try image.readUInt32(at: cursor)
            if cursor > prologue + 4 && (word == ARM64.pacibsp || word == ARM64.btiC) {
                return nil
            }
            if let movSrcX2Reg = Self.decodeMovCalleeRegFromX2(word) {
                ctxReg = movSrcX2Reg
            }
            if let _ = ARM64.branchLinkTarget(instruction: word, at: cursor), ctxReg != nil {
                for lookahead in 1...3 {
                    let checkOff = cursor + UInt64(lookahead * 4)
                    guard checkOff + 4 <= preambleEnd else { break }
                    let checkWord = try image.readUInt32(at: checkOff)
                    if Self.isCBZW0(checkWord) {
                        cbzOffset = checkOff
                        break
                    }
                }
                if cbzOffset != nil { break }
            }
            cursor += 4
        }

        guard let ctxReg, let cbzOffset else { return nil }

        // Immediately after `cbz w0` lies the error/cleanup epilogue:
        //   mov  x<resReg>, #0x100000001   (0xB20003E0 | resReg)
        // L_cleanup:
        //   ldr  w<tmp>, [x<ctxReg>, #imm]
        //   tbnz/cbnz w<tmp>, ..., L_ret
        //   mov  x0, x<ctxReg>
        //   bl   <eval_cleanup>
        // L_ret:
        //   mov  x0, x<resReg>
        //   ... (ldp callee-saved regs / add sp)
        //   retab (or autibsp; ret)
        let movResultOff = cbzOffset + 4
        guard movResultOff + 8 * 4 <= execRange.upperBound else { return nil }
        let movResultWord = try image.readUInt32(at: movResultOff)
        guard let resReg = Self.decodeMovResultSentinel(movResultWord) else {
            return nil
        }

        let cleanupLabel = movResultOff + 4
        let ldrFlagsWord = try image.readUInt32(at: cleanupLabel)
        guard let tmpReg = Self.decodeLDRWImmediate(ldrFlagsWord, expectedBase: ctxReg) else {
            return nil
        }

        let branchOffset = cleanupLabel + 4
        let branchWord = try image.readUInt32(at: branchOffset)
        guard Self.branchTestsRegister(branchWord, register: tmpReg),
              let returnLabel = ARM64.anyConditionalTarget(instruction: branchWord, at: branchOffset),
              returnLabel == branchOffset + 12
        else {
            return nil
        }

        let expectedMovX0Ctx = Self.encodeMovX(destination: 0, source: ctxReg)
        let cleanupCallOff = branchOffset + 8
        guard try image.readUInt32(at: branchOffset + 4) == expectedMovX0Ctx,
              let cleanupTarget = ARM64.branchLinkTarget(
                  instruction: try image.readUInt32(at: cleanupCallOff),
                  at: cleanupCallOff
              ),
              executableRange(containing: cleanupTarget, in: layout) != nil
        else {
            return nil
        }

        let expectedMovX0Res = Self.encodeMovX(destination: 0, source: resReg)
        guard try image.readUInt32(at: returnLabel) == expectedMovX0Res else {
            return nil
        }

        var retOffset: UInt64?
        let epilogueLimit = min(execRange.upperBound, returnLabel + 12 * 4)
        var epCursor = returnLabel + 4
        while epCursor + 4 <= epilogueLimit {
            let word = try image.readUInt32(at: epCursor)
            if ARM64.isReturn(word) {
                retOffset = epCursor
                break
            }
            epCursor += 4
        }
        guard let retOffset else { return nil }

        // The native eval body resumes immediately after the error epilogue.
        let stockBodyTarget = retOffset + 4
        guard stockBodyTarget + 4 <= execRange.upperBound else { return nil }
        let bodyStartWord = try image.readUInt32(at: stockBodyTarget)
        guard bodyStartWord != ARM64.pacibsp,
              bodyStartWord != ARM64.btiC,
              bodyStartWord != 0
        else {
            return nil
        }

        // Locate the unique native `SB_ALLOW` return tail inside `eval`:
        //   mov x<resReg>, #0   (or mov w<resReg>, #0)
        //   b   <cleanupLabel>
        let tailScanLimit = min(execRange.upperBound, stockBodyTarget + 256 * 4)
        var allowTails: [UInt64] = []
        var tailCursor = stockBodyTarget
        while tailCursor + 8 <= tailScanLimit {
            let w0 = try image.readUInt32(at: tailCursor)
            if w0 == ARM64.pacibsp || w0 == ARM64.btiC {
                break
            }
            let w1 = try image.readUInt32(at: tailCursor + 4)
            if Self.isMovZero(w0, destination: resReg),
               ARM64.directBranchTarget(instruction: w1, at: tailCursor + 4) == cleanupLabel
            {
                allowTails.append(tailCursor)
            }
            tailCursor += 4
        }

        guard let allowTail = allowTails.only,
              let originalCBZ = ARM64.encodeCompareBranch(
                  like: 0x3400_0000,
                  at: cbzOffset,
                  target: stockBodyTarget
              ),
              let patchedCBZ = ARM64.encodeCompareBranch(
                  like: 0x3400_0000,
                  at: cbzOffset,
                  target: allowTail
              )
        else {
            return nil
        }

        let currentWord = try image.readUInt32(at: cbzOffset)
        guard currentWord == originalCBZ || currentWord == patchedCBZ else {
            return nil
        }

        return EvalCandidate(
            functionEntry: entry,
            cbzOffset: cbzOffset,
            originalWord: originalCBZ,
            replacementWord: patchedCBZ,
            stockBodyTarget: stockBodyTarget,
            allowTail: allowTail
        )
    }

    // MARK: - Syscall mask unpack bypass (`sb_unpack_syscall_masks`)

    private func resolveSkipSyscallMasksPatch(
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> PatchRecord {
        let logAnchor = "failed to populate syscall masks for \"%s\": %d"
        let anchorOffsets = image.findAll(utf8: logAnchor, nulTerminated: true)
        guard let anchorOffset = anchorOffsets.only else {
            if anchorOffsets.isEmpty {
                throw PatchfinderError.missingAnchor(logAnchor)
            }
            throw PatchfinderError.ambiguousAnchor(logAnchor, count: anchorOffsets.count)
        }

        let refs = try layout.adrpAddReferences(toFileOffset: anchorOffset)
        guard let ref = refs.only else {
            if refs.isEmpty {
                throw PatchfinderError.noCandidate("syscall mask failure log xref")
            }
            throw PatchfinderError.ambiguousCandidate(
                "syscall mask failure log xref",
                offsets: refs.map(\.adrpOffset)
            )
        }

        guard let unpackRange = executableRange(containing: ref.adrpOffset, in: layout) else {
            throw PatchfinderError.invalidFixture("syscall mask xref outside executable range")
        }

        let lookbackStart = max(unpackRange.lowerBound, ref.adrpOffset &- min(ref.adrpOffset - unpackRange.lowerBound, 12 * 4))
        var blCandidates: [UInt64] = []
        var scan = lookbackStart
        while scan + 12 <= ref.adrpOffset {
            let word = try image.readUInt32(at: scan)
            if let target = ARM64.branchLinkTarget(instruction: word, at: scan),
               executableRange(containing: target, in: layout) != nil
            {
                let hasReturnCheck = (1...3).contains { delta -> Bool in
                    let probe = scan + UInt64(delta * 4)
                    guard probe < ref.adrpOffset,
                          let w = try? image.readUInt32(at: probe),
                          Self.isCBZW0(w),
                          let skipTarget = ARM64.conditionalTarget(instruction: w, at: probe)
                    else { return false }
                    return skipTarget > ref.adrpOffset
                }
                if hasReturnCheck {
                    blCandidates.append(target)
                }
            }
            scan += 4
        }

        guard let helperEntry = blCandidates.only else {
            if blCandidates.isEmpty {
                throw PatchfinderError.noCandidate("sb_unpack_syscall_masks call")
            }
            throw PatchfinderError.ambiguousCandidate("sb_unpack_syscall_masks call", offsets: blCandidates)
        }

        guard let helperExecRange = executableRange(containing: helperEntry, in: layout) else {
            throw PatchfinderError.invalidFixture("sb_unpack_syscall_masks outside executable range")
        }
        let prologue = ARM64.stubStart(atEntry: helperEntry, in: image)
        guard prologue + 16 * 4 <= helperExecRange.upperBound,
              try image.readUInt32(at: prologue) == ARM64.pacibsp
        else {
            throw PatchfinderError.noCandidate("sb_unpack_syscall_masks PACIBSP entry")
        }

        // Bound the scan to the helper function body (stopping before the next
        // function's `PACIBSP` or `BTI C`).
        var funcEnd = min(helperExecRange.upperBound, prologue + 320 * 4)
        var boundCursor = prologue + 4
        while boundCursor + 4 <= funcEnd {
            let w = try image.readUInt32(at: boundCursor)
            if w == ARM64.pacibsp || w == ARM64.btiC {
                funcEnd = boundCursor
                break
            }
            boundCursor += 4
        }

        // Locate the first op-table lookup stanza near entry:
        //   <branchOffset>:  add x2, sp, #spSlot      (replaced with b L_zero_return)
        //   movW1Offset:     mov w1, #op0             (22H390: 0x99 = syscall-unix)
        //                    bl  op_table_lookup
        //                    cbz w0, L_unpack
        //                    mov w0, #1
        //                    b   L_epilogue
        let firstLookupLimit = min(funcEnd, prologue + 40 * 4)
        var firstLookupMatches: [(branchOffset: UInt64, epilogueOffset: UInt64)] = []
        var cursor = prologue + 8
        while cursor + 5 * 4 <= firstLookupLimit {
            let wMovW1 = try image.readUInt32(at: cursor)
            let wBL = try image.readUInt32(at: cursor + 4)
            let wCBZ = try image.readUInt32(at: cursor + 8)
            let wMovErr = try image.readUInt32(at: cursor + 12)
            let wBEpi = try image.readUInt32(at: cursor + 16)
            if Self.isMovZImmediate(wMovW1, register: 1),
               let lookupTarget = ARM64.branchLinkTarget(instruction: wBL, at: cursor + 4),
               executableRange(containing: lookupTarget, in: layout) != nil,
               Self.isCBZW0(wCBZ),
               let continueTarget = ARM64.conditionalTarget(instruction: wCBZ, at: cursor + 8),
               continueTarget >= cursor + 20,
               wMovErr == 0x5280_0020, // MOV W0, #1
               let epilogueTarget = ARM64.directBranchTarget(instruction: wBEpi, at: cursor + 16),
               epilogueTarget > prologue,
               epilogueTarget < funcEnd,
               try hasReturnEpilogue(at: epilogueTarget, limit: funcEnd, in: image)
            {
                firstLookupMatches.append((cursor - 4, epilogueTarget))
            }
            cursor += 4
        }

        guard let lookupAnchor = firstLookupMatches.only else {
            if firstLookupMatches.isEmpty {
                throw PatchfinderError.noCandidate("sb_unpack_syscall_masks first op lookup")
            }
            throw PatchfinderError.ambiguousCandidate(
                "sb_unpack_syscall_masks first op lookup",
                offsets: firstLookupMatches.map(\.branchOffset)
            )
        }

        let branchOffset = lookupAnchor.branchOffset
        let epilogueOffset = lookupAnchor.epilogueOffset

        // Require the stack-slot and first mask pointer zero stores immediately
        // ahead of `branchOffset`, recovering `spSlot` for exact preimage checks.
        var spSlots: [UInt64] = []
        var maskZeroCount = 0
        var preCursor = prologue + 4
        while preCursor < branchOffset {
            let w = try image.readUInt32(at: preCursor)
            if let imm = Self.decodeStrXZRStackSlot(w) {
                spSlots.append(imm)
            } else if Self.isStrXZRBaseOffset(w) {
                maskZeroCount += 1
            }
            preCursor += 4
        }

        guard let spSlot = spSlots.only, maskZeroCount >= 1 else {
            throw PatchfinderError.noCandidate("sb_unpack_syscall_masks zero-init stores")
        }

        // Locate the unique `MOV W0, #0` tail that exits cleanly via `epilogueOffset`.
        var zeroTails: [UInt64] = []
        var tailCursor = prologue + 4
        while tailCursor + 4 <= funcEnd {
            let w = try image.readUInt32(at: tailCursor)
            if w == ARM64.movW0Zero {
                let isFallthrough = (tailCursor + 4 == epilogueOffset)
                var isBranchToEpi = false
                if tailCursor + 8 <= funcEnd {
                    let nextWord = try image.readUInt32(at: tailCursor + 4)
                    isBranchToEpi = ARM64.directBranchTarget(
                        instruction: nextWord,
                        at: tailCursor + 4
                    ) == epilogueOffset
                }
                if isFallthrough || isBranchToEpi {
                    zeroTails.append(tailCursor)
                }
            }
            tailCursor += 4
        }

        guard let zeroTail = zeroTails.only else {
            if zeroTails.isEmpty {
                throw PatchfinderError.noCandidate("sb_unpack_syscall_masks zero return tail")
            }
            throw PatchfinderError.ambiguousCandidate(
                "sb_unpack_syscall_masks zero return tail",
                offsets: zeroTails
            )
        }

        guard spSlot < 0x1000,
              let expectedOriginalAdd = ARM64.encodeAddImmediate(
                  destination: 2,
                  source: 31,
                  immediate: UInt32(spSlot)
              ),
              let replacementBranch = ARM64.encodeDirectBranch(
                  link: false,
                  instructionOffset: branchOffset,
                  target: zeroTail
              )
        else {
            throw PatchfinderError.invalidFixture("sb_unpack_syscall_masks branch encoding out of range")
        }

        let currentWord = try image.readUInt32(at: branchOffset)
        guard currentWord == expectedOriginalAdd || currentWord == replacementBranch else {
            throw PatchfinderError.preimageMismatch(
                id: "kernel.hybrid-sandbox.skip-syscall-masks",
                offset: branchOffset,
                expected: Self.littleEndianData(expectedOriginalAdd),
                found: Self.littleEndianData(currentWord)
            )
        }

        return PatchRecord(
            id: "kernel.hybrid-sandbox.skip-syscall-masks",
            component: "kernelcache",
            offset: branchOffset,
            original: expectedOriginalAdd,
            replacement: replacementBranch,
            summary: "Skip op-ID syscall mask unpacking and return success with cleared masks",
            evidence: [
                "log xref @ \(ref.adrpOffset.hex) -> sb_unpack_syscall_masks @ \(helperEntry.hex)",
                "jump to native mov w0, #0 return tail @ \(zeroTail.hex)",
            ]
        )
    }

    // MARK: - Container upcall bypass (`mpo_cred_label_update_execve`)

    /// Skips `container_upcall(cred, &ctx)` inside `Sandbox.kext`'s
    /// `mpo_cred_label_update_execve` by rewriting the `BL container_upcall`
    /// call site to `MOV W0, #0`.
    ///
    /// ### Decoded instructions (`22H390` @ `0x2f91ec8`)
    /// - Original: `0x9400_3dce` (LE `ce3d0094`) -> `bl container_upcall`
    ///   - Fixed `[31:26] = 100101` (`BL`), variable `[25:0] = imm26` signed
    ///     word displacement (`+0xf738` -> `0x2fa1600`).
    /// - Replacement: `0x5280_0000` (LE `00008052`, `ARM64.movW0Zero`) -> `mov w0, #0`
    ///   - `MOVZ W0, #0`: `sf=0`, `opc=10`, `100101`, `hw=00`, `imm16=0`, `Rd=0`.
    ///   - All 32 bits are PC-independent constants; zero-extends `w0 = 0` into `x0`.
    ///
    /// ### BTI/PAC & ABI safety
    /// - Modifies a single interior `BL` instruction, leaving `pacibsp` at entry,
    ///   `retab` epilogues, and `cbz w0, <sandbox_apply>` branch targets intact.
    /// - No `BTI` landing pad is removed or introduced.
    /// - `x0` (`cred`) and `x1` (`&ctx`) held arguments strictly for the removed
    ///   call; immediately following `cbz w0` consumes `w0 == 0` and jumps to
    ///   the `sandbox_apply` path using only `sp` and callee-saved `x21`/`x22`.
    /// - Preserves `check_container_entitlements` and the `cs_identity != NULL`
    ///   guard ahead of the upcall, while avoiding dead Mach packet allocation
    ///   and `HOST_CONTAINERD_PORT` log spam.
    private func resolveSkipContainerUpcallPatch(
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> PatchRecord {
        let upcallErrorAnchor = "failed to upcall to containermanagerd for a platform app"
        let upcallStrings = image.findAll(utf8: upcallErrorAnchor, nulTerminated: true)
        guard let upcallStringOffset = upcallStrings.only else {
            if upcallStrings.isEmpty {
                throw PatchfinderError.missingAnchor(upcallErrorAnchor)
            }
            throw PatchfinderError.ambiguousAnchor(upcallErrorAnchor, count: upcallStrings.count)
        }

        let upcallRefs = collapseADRPAddReferences(
            try layout.adrpAddReferences(toFileOffset: upcallStringOffset)
        )
        guard let upcallRef = upcallRefs.only else {
            if upcallRefs.isEmpty {
                throw PatchfinderError.missingAnchor("\(upcallErrorAnchor) xref")
            }
            throw PatchfinderError.ambiguousAnchor("\(upcallErrorAnchor) xref", count: upcallRefs.count)
        }

        let adrpOffset = upcallRef.adrpOffset
        let addOffset = upcallRef.addOffset
        guard adrpOffset >= 16,
              let execRange = executableRange(containing: adrpOffset, in: layout),
              let fnStart = ARM64.functionStart(beforeOrAt: adrpOffset, in: image, layout: layout)
        else {
            throw PatchfinderError.missingAnchor("mpo_cred_label_update_execve function around \(adrpOffset.hex)")
        }

        let fnEnd = ARM64.nextFunctionStart(after: fnStart, in: image, layout: layout, limit: 0x6000)
        let arg0Offset = adrpOffset - 16
        let arg1Offset = adrpOffset - 12
        let blOffset = adrpOffset - 8
        let cbzOffset = adrpOffset - 4
        let errBranchOffset = addOffset + 4

        guard execRange.contains(fnStart),
              arg0Offset > fnStart,
              errBranchOffset + 4 <= min(fnEnd, execRange.upperBound)
        else {
            throw PatchfinderError.missingAnchor("mpo_cred_label_update_execve upcall site window")
        }

        // Immediately after `blOffset`:
        //   cbz w0, <sandbox_apply>      (jumps back before `blOffset` inside `fnStart..<blOffset`)
        //   adrp/add <upcallErrorAnchor>
        //   b <error_exit>               (unconditional B inside `fnStart..<fnEnd`)
        let cbzWord = try image.readUInt32(at: cbzOffset)
        guard Self.isCBZW0(cbzWord),
              let cbzVA = layout.virtualAddress(forFileOffset: cbzOffset),
              let successTargetVA = ARM64.conditionalTarget(instruction: cbzWord, at: cbzVA),
              let successTarget = layout.fileOffset(forVirtualAddress: successTargetVA),
              successTarget > fnStart,
              successTarget < blOffset
        else {
            throw PatchfinderError.missingAnchor("container_upcall CBZ W0 success branch")
        }

        let errBranchWord = try image.readUInt32(at: errBranchOffset)
        guard Self.isUnconditionalDirectBranch(errBranchWord),
              let errBranchVA = layout.virtualAddress(forFileOffset: errBranchOffset),
              let failTargetVA = ARM64.directBranchTarget(instruction: errBranchWord, at: errBranchVA),
              let failTarget = layout.fileOffset(forVirtualAddress: failTargetVA),
              failTarget > fnStart,
              failTarget < fnEnd,
              failTarget != errBranchOffset
        else {
            throw PatchfinderError.missingAnchor("container_upcall error exit branch")
        }

        // Argument setup immediately ahead of `blOffset` (either instruction order):
        //   add x1, sp, #imm12   (&ctx)
        //   mov x0, x<cred>      (cred, non-zero / non-SP)
        let argWord0 = try image.readUInt32(at: arg0Offset)
        let argWord1 = try image.readUInt32(at: arg1Offset)
        let hasExpectedArgSetup =
            (Self.isAddX1SPImmediate(argWord0) && Self.isMovX0FromNonZeroGPR(argWord1))
            || (Self.isMovX0FromNonZeroGPR(argWord0) && Self.isAddX1SPImmediate(argWord1))
        guard hasExpectedArgSetup else {
            throw PatchfinderError.missingAnchor("container_upcall argument setup (x0=cred, x1=&ctx)")
        }

        // Secondary domain cross-check: `"attempting to use a container without a code signing identity."`
        // must also exist uniquely and have a unique ADRP+ADD xref inside `fnStart..<fnEnd`.
        let csIdentityAnchor = "attempting to use a container without a code signing identity."
        let csStrings = image.findAll(utf8: csIdentityAnchor, nulTerminated: true)
        guard let csStringOffset = csStrings.only else {
            if csStrings.isEmpty {
                throw PatchfinderError.missingAnchor(csIdentityAnchor)
            }
            throw PatchfinderError.ambiguousAnchor(csIdentityAnchor, count: csStrings.count)
        }

        let csRefs = collapseADRPAddReferences(
            try layout.adrpAddReferences(toFileOffset: csStringOffset)
        ).filter { $0.adrpOffset > fnStart && $0.addOffset < fnEnd }
        guard let csRef = csRefs.only else {
            if csRefs.isEmpty {
                throw PatchfinderError.missingAnchor("\(csIdentityAnchor) xref in \(fnStart.hex)")
            }
            throw PatchfinderError.ambiguousAnchor("\(csIdentityAnchor) xref", count: csRefs.count)
        }

        // Verify patch site pre-image: clean `BL container_upcall` or already-patched `MOV W0, #0`.
        let patchWord = try image.readUInt32(at: blOffset)
        let expectedOriginalWord: UInt32
        let upcallTargetDescription: String

        if let blVA = layout.virtualAddress(forFileOffset: blOffset),
           let targetVA = ARM64.branchLinkTarget(instruction: patchWord, at: blVA),
           let target = layout.fileOffset(forVirtualAddress: targetVA),
           target != fnStart,
           executableRange(containing: target, in: layout) != nil
        {
            expectedOriginalWord = patchWord
            upcallTargetDescription = target.hex
        } else if patchWord == ARM64.movW0Zero {
            if let recovered = try recoverContainerUpcallCall(
                at: blOffset,
                callerStart: fnStart,
                in: image,
                layout: layout
            ) {
                expectedOriginalWord = recovered.originalBLWord
                upcallTargetDescription = recovered.target.hex
            } else {
                expectedOriginalWord = ARM64.movW0Zero
                upcallTargetDescription = "already-patched"
            }
        } else {
            throw PatchfinderError.missingAnchor("container_upcall BL at \(blOffset.hex)")
        }

        return PatchRecord(
            id: "kernel.hybrid-sandbox.skip-container-upcall",
            component: "kernelcache",
            offset: blOffset,
            original: expectedOriginalWord,
            replacement: ARM64.movW0Zero,
            summary: "Skip dead containermanagerd Mach upcall in mpo_cred_label_update_execve",
            evidence: [
                "upcall error xref @ \(adrpOffset.hex) in \(fnStart.hex)..<\(fnEnd.hex)",
                "cs_identity error xref @ \(csRef.adrpOffset.hex)",
                "bl \(upcallTargetDescription) -> mov w0, #0 before cbz w0 @ \(cbzOffset.hex)",
            ]
        )
    }

    /// Semantically recovers `container_upcall` when `blOffset` already holds
    /// `MOV W0, #0` by tracing `"Failed to get the HOST_CONTAINERD_PORT port: %d"`
    /// -> `container_manager_get_process_containers` and isolating its unique
    /// caller outside `mpc_syscall` (`"container list get: ..."`).
    /// Returns `nil` if the `HOST_CONTAINERD_PORT` diagnostic string is absent
    /// (allowing minimal already-patched synthetic inputs to resolve cleanly),
    /// while still failing closed on ambiguous anchors or callers.
    private func recoverContainerUpcallCall(
        at blOffset: UInt64,
        callerStart: UInt64,
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> (target: UInt64, originalBLWord: UInt32)? {
        let hostPortAnchor = "Failed to get the HOST_CONTAINERD_PORT port: %d"
        let hostPortStrings = image.findAll(utf8: hostPortAnchor, nulTerminated: true)
        guard !hostPortStrings.isEmpty else {
            return nil
        }
        guard let hostPortString = hostPortStrings.only else {
            throw PatchfinderError.ambiguousAnchor(hostPortAnchor, count: hostPortStrings.count)
        }

        let hostPortRefs = collapseADRPAddReferences(
            try layout.adrpAddReferences(toFileOffset: hostPortString)
        )
        guard let hostPortRef = hostPortRefs.only else {
            if hostPortRefs.isEmpty {
                throw PatchfinderError.missingAnchor("\(hostPortAnchor) xref")
            }
            throw PatchfinderError.ambiguousAnchor("\(hostPortAnchor) xref", count: hostPortRefs.count)
        }

        guard let cmGetContainers = ARM64.functionStart(
            beforeOrAt: hostPortRef.adrpOffset,
            in: image,
            layout: layout
        ),
        let cmGetContainersVA = layout.virtualAddress(forFileOffset: cmGetContainers)
        else {
            throw PatchfinderError.missingAnchor("container_manager_get_process_containers")
        }

        var mpcSyscallStart: UInt64?
        let listAnchor = "container list get:"
        let listStrings = image.findAll(utf8: listAnchor, nulTerminated: false)
        if listStrings.count > 1 {
            throw PatchfinderError.ambiguousAnchor(listAnchor, count: listStrings.count)
        }
        if let listSubstring = listStrings.only {
            let listCString = Self.containingCStringStart(beforeOrAt: listSubstring, in: image)
            let listRefs = collapseADRPAddReferences(
                try layout.adrpAddReferences(toFileOffset: listCString)
            )
            guard let listRef = listRefs.only else {
                if listRefs.isEmpty {
                    throw PatchfinderError.missingAnchor("\(listAnchor) xref")
                }
                throw PatchfinderError.ambiguousAnchor("\(listAnchor) xref", count: listRefs.count)
            }
            guard let listFn = ARM64.functionStart(
                beforeOrAt: listRef.adrpOffset,
                in: image,
                layout: layout
            ) else {
                throw PatchfinderError.missingAnchor("mpc_syscall container list get function")
            }
            mpcSyscallStart = listFn
        }

        var callerEntries: Set<UInt64> = []
        for range in layout.executableFileRanges {
            var cursor = (range.lowerBound + 3) & ~UInt64(3)
            let limit = min(range.upperBound, UInt64(image.count))
            while cursor + 4 <= limit {
                let word = try image.readUInt32(at: cursor)
                if (word & 0xFC00_0000) == 0x9400_0000,
                   let callVA = layout.virtualAddress(forFileOffset: cursor),
                   let targetVA = ARM64.branchLinkTarget(instruction: word, at: callVA),
                   targetVA == cmGetContainersVA,
                   let entry = ARM64.functionStart(beforeOrAt: cursor, in: image, layout: layout),
                   entry != mpcSyscallStart
                {
                    callerEntries.insert(entry)
                }
                cursor += 4
            }
        }

        guard let upcallEntry = callerEntries.only else {
            if callerEntries.isEmpty {
                throw PatchfinderError.missingAnchor("container_upcall caller of container_manager_get_process_containers")
            }
            throw PatchfinderError.ambiguousAnchor(
                "container_upcall caller of container_manager_get_process_containers",
                count: callerEntries.count
            )
        }

        guard upcallEntry != callerStart,
              let blVA = layout.virtualAddress(forFileOffset: blOffset),
              let upcallVA = layout.virtualAddress(forFileOffset: upcallEntry),
              let encodedBL = ARM64.encodeDirectBranch(link: true, instructionOffset: blVA, target: upcallVA)
        else {
            throw PatchfinderError.missingAnchor("container_upcall BL encoding at \(blOffset.hex)")
        }

        return (upcallEntry, encodedBL)
    }

    // MARK: - Helpers

    /// `MachOLayout.adrpAddReferences` pairs any `ADRP` within 8 instructions
    /// of a matching-register `ADD`. When two `ADRP`s targeting the same page
    /// and register sit within that window (e.g., adjacent error blocks in
    /// `mpo_cred_label_update_execve`), keep only the closest preceding `ADRP`
    /// for each distinct `ADD` instruction.
    private func collapseADRPAddReferences(_ refs: [ADRPAddReference]) -> [ADRPAddReference] {
        var byAddOffset: [UInt64: ADRPAddReference] = [:]
        for ref in refs {
            if let existing = byAddOffset[ref.addOffset] {
                if ref.adrpOffset > existing.adrpOffset {
                    byAddOffset[ref.addOffset] = ref
                }
            } else {
                byAddOffset[ref.addOffset] = ref
            }
        }
        return byAddOffset.values.sorted { $0.addOffset < $1.addOffset }
    }

    private static func containingCStringStart(beforeOrAt offset: UInt64, in image: BinaryImage) -> UInt64 {
        var cursor = Int(offset)
        while cursor > 0, image.data[cursor - 1] != 0 {
            cursor -= 1
        }
        return UInt64(cursor)
    }

    /// Resolve either an unchained kernel virtual address (`0xFFFF_...`) or a
    /// chained fixup pointer whose low 32 bits store the file offset (as in
    /// `22H390` `mac_policy_conf` / `mpc_ops`).
    private func resolvePointer(
        _ raw: UInt64,
        in image: BinaryImage,
        layout: MachOLayout
    ) -> UInt64? {
        guard raw != 0 else { return nil }
        if (raw >> 48) == 0xFFFF {
            guard let mapped = layout.fileOffset(forVirtualAddress: raw),
                  mapped < UInt64(image.count)
            else {
                return nil
            }
            return mapped
        }
        if let mapped = layout.fileOffset(forVirtualAddress: raw),
           mapped < UInt64(image.count)
        {
            return mapped
        }
        let low32 = UInt64(UInt32(truncatingIfNeeded: raw))
        guard low32 > 0, low32 < UInt64(image.count) else { return nil }
        return low32
    }

    private func executableRange(containing offset: UInt64, in layout: MachOLayout) -> Range<UInt64>? {
        layout.executableFileRanges.first { $0.contains(offset) }
    }

    private func hasValidCodeEntry(at entry: UInt64, in image: BinaryImage) throws -> Bool {
        guard entry + 4 <= UInt64(image.count) else { return false }
        let first = try image.readUInt32(at: entry)
        if first == ARM64.pacibsp || first == ARM64.btiC {
            return true
        }
        return false
    }

    private func hasReturnEpilogue(
        at offset: UInt64,
        limit: UInt64,
        in image: BinaryImage
    ) throws -> Bool {
        let end = min(limit, offset + 10 * 4)
        var cursor = offset
        while cursor + 4 <= end {
            let word = try image.readUInt32(at: cursor)
            if ARM64.isReturn(word) { return true }
            cursor += 4
        }
        return false
    }

    // MARK: - Decoded ARM64 primitives

    /// `MOV Xd, X2` encoded as `ORR Xd, XZR, X2` (`0xAA02_03E0 | Rd`).
    /// Accepts callee-saved `X19...X28`.
    private static func decodeMovCalleeRegFromX2(_ word: UInt32) -> Int? {
        guard (word & 0xFFFF_FFE0) == 0xAA02_03E0 else { return nil }
        let rd = Int(word & 0x1F)
        return (19...28).contains(rd) ? rd : nil
    }

    /// `CBZ W0, #imm19`: sf=0, op=0, fixed 011010 (`0x3400_0000`), Rt=W0 (`0`).
    private static func isCBZW0(_ word: UInt32) -> Bool {
        (word & 0xFF00_001F) == 0x3400_0000
    }

    /// Unconditional direct `B #imm26`: op=0 (`0x1400_0000`), fixed `[31:26]=000101`.
    private static func isUnconditionalDirectBranch(_ word: UInt32) -> Bool {
        (word & 0xFC00_0000) == 0x1400_0000
    }

    /// `ADD X1, SP, #imm12` (`sf=1, op=0, S=0, 10001, sh[23]=0, Rn=31 (SP), Rd=1 (X1)`).
    private static func isAddX1SPImmediate(_ word: UInt32) -> Bool {
        (word & 0xFF80_03FF) == 0x9100_03E1
    }

    /// `MOV X0, Xn` (`ORR X0, XZR, Xn`: `0xAA00_03E0 | (Rn << 16)`), rejecting `X0` and `XZR`/`SP`.
    private static func isMovX0FromNonZeroGPR(_ word: UInt32) -> Bool {
        guard (word & 0xFFE0_FFE0) == 0xAA00_03E0 else { return false }
        let rn = (word >> 16) & 0x1F
        return rn != 0 && rn != 31
    }

    /// `MOV Xd, #0x100000001` (`ORR Xd, XZR, #0x100000001`, 32-bit repeating
    /// bitmask `0x00000001`: sf=1, N=0, immr=0, imms=0 -> `0xB200_03E0 | Rd`).
    /// Accepts callee-saved `X19...X28`.
    private static func decodeMovResultSentinel(_ word: UInt32) -> Int? {
        guard (word & 0xFFFF_FFE0) == 0xB200_03E0 else { return nil }
        let rd = Int(word & 0x1F)
        return (19...28).contains(rd) ? rd : nil
    }

    /// `LDR Wt, [Xn, #pimm]` (32-bit unsigned immediate offset, `0xB940_0000`).
    private static func decodeLDRWImmediate(_ word: UInt32, expectedBase rn: Int) -> Int? {
        let baseMask: UInt32 = 0xFFC0_03E0
        let expectedPrefix = UInt32(0xB940_0000) | (UInt32(rn & 0x1F) << 5)
        guard (word & baseMask) == expectedPrefix else { return nil }
        return Int(word & 0x1F)
    }

    /// Matches `TBNZ/TBZ Rt, #bit, target` or `CBNZ/CBZ Wt, target` testing `register`.
    private static func branchTestsRegister(_ word: UInt32, register: Int) -> Bool {
        let rt = Int(word & 0x1F)
        guard rt == register else { return false }
        let isTestBranch = (word & 0x7E00_0000) == 0x3600_0000
        let isCompareBranch = (word & 0x7E00_0000) == 0x3400_0000
        return isTestBranch || isCompareBranch
    }

    /// `MOV Xd, Xm` (`ORR Xd, XZR, Xm` = `0xAA00_03E0 | (Rm << 16) | Rd`).
    private static func encodeMovX(destination rd: Int, source rm: Int) -> UInt32 {
        0xAA00_03E0 | (UInt32(rm & 0x1F) << 16) | UInt32(rd & 0x1F)
    }

    /// `MOV Xd, #0` (`MOVZ Xd, #0` = `0xD280_0000 | Rd`) or `MOV Wd, #0` (`0x5280_0000 | Rd`).
    private static func isMovZero(_ word: UInt32, destination rd: Int) -> Bool {
        word == (0xD280_0000 | UInt32(rd & 0x1F))
            || word == (0x5280_0000 | UInt32(rd & 0x1F))
    }

    /// `MOVZ Wd, #imm16` (`0x5280_0000` with imm16 in bits `20..5`, shift=0).
    private static func isMovZImmediate(_ word: UInt32, register rd: Int) -> Bool {
        (word & 0xFFE0_001F) == (0x5280_0000 | UInt32(rd & 0x1F))
    }

    /// `STR XZR, [SP, #imm12*8]`: `size=11, V=0, opc=00, imm12, Rn=31, Rt=31`.
    private static func decodeStrXZRStackSlot(_ word: UInt32) -> UInt64? {
        guard (word & 0xFFC0_03FF) == 0xF900_03FF else { return nil }
        let imm12 = UInt64((word >> 10) & 0xFFF)
        return imm12 * 8
    }

    /// `STR XZR, [Xn, #imm12*8]` where `Rn != SP (31)`.
    private static func isStrXZRBaseOffset(_ word: UInt32) -> Bool {
        guard (word & 0xFFC0_001F) == 0xF900_001F else { return false }
        let rn = (word >> 5) & 0x1F
        return rn != 31
    }

    private static func littleEndianData(_ word: UInt32) -> Data {
        var le = word.littleEndian
        return withUnsafeBytes(of: &le) { Data($0) }
    }
}

private extension Collection {
    var only: Element? { count == 1 ? first : nil }
}
