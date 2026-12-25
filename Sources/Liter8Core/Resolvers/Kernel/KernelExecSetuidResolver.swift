import Foundation

/// Restores XNU's `#if CONFIG_SETUID` credential update inside
/// `exec_handle_sugid()` (`bsd/kern/kern_exec.c`) on release arm64 kernels where
/// `SECURITY_RELEASE` compiles `CONFIG_SETUID` out.
///
/// ### Why `KernelMountSuidResolver` alone is not enough
///
/// `KernelMountSuidResolver` lets root clear `MNT_NOSUID` on `/private/var` so
/// `exec_check_permissions()` preserves `VSUID`/`VSGID` in
/// `imgp->ip_origvattr->va_mode`. In `xnu-11417` (`config/MASTER.arm64`),
/// however, `options CONFIG_SETUID` is only included in `SECURITY_DEV` and
/// `SECURITY_DEBUG`. In `SECURITY_RELEASE`, `exec_handle_sugid()` still tests
/// `va_mode & (VSUID | VSGID)` and sets `P_SUGID` on `p->p_flag`, but the
/// `#if CONFIG_SETUID` `kauth_cred_proc_update()` calls that update `cr_uid`,
/// `cr_svuid`, `cr_groups[0]`, `cr_svgid`, `cr_gmuid`, and `cr_flags` are
/// omitted. As a result, setuid binaries (`sudo`, `su`, `passwd`, etc.) run
/// with `P_SUGID` set while keeping the caller's `euid`.
///
/// ### Semantic discovery and PPL-safe restoration
///
/// 1. Locate `exec_handle_sugid()` via the unique `ADRP+ADD` reference to the
///    NUL-terminated `"/dev/null"` string in `__TEXT_EXEC` (used when opening
///    standard descriptors 0..2 for `P_SUGID` processes).
/// 2. Inside `exec_handle_sugid()`, locate `OSBitAndAtomic(~P_SUGID, &p->p_flag)`
///    (`mov w8, #0x100; ldclr w8, w8, [x23]`) and trace the immediately
///    following `VSUID` (`tbz wMode, #11`) and `VSGID` (`tbnz wMode, #10`)
///    checks to derive:
///    - `imgp->ip_origvattr` offset (`0x30`), `va_mode` (`0x4c`), `va_uid`
///      (`0x44`), `va_gid` (`0x48`),
///    - `ucred` `cr_uid` (`0x18`), `cr_ngroups` (`0x24`), `cr_groups` (`0x28`),
///    - the primary sugid entry branch (`cbz w0, <postMac>` after `mov w22, #0`),
///    - the member-VSGID entry branch (`cbnz w0, <macTransition>` after
///      `mov w22, #1`),
///    - `<macTransition>` and `<postMac>`, and
///    - `kauth_cred_proc_update()` via the unique `bl` in `<macTransition>`
///      preceded by `mov x0, <procReg>; mov w1, #0`.
/// 3. Allocate a 75-word executable padding cave at the tail of the largest
///    unclaimed zero run in `com.apple.kernel` `__TEXT_EXEC` (never `__PPLTEXT`).
/// 4. Redirect both sugid entry branches (`b <cave>`) to a shim that constructs
///    a stack block with a `PACIA`-signed invoke pointer (`&block->invoke`) and
///    calls `kauth_cred_proc_update(p, PROC_SETTOKEN_NONE, &block)`. The
///    callback implements the exact `kauth_cred_model_setresuid` and
///    `kauth_cred_model_setresgid` semantics on the kernel-provided `model`
///    credential, letting XNU's own `zalloc_ro_update_field_atomic` commit the
///    new `ucred` under PPL.
public struct KernelExecSetuidResolver: Sendable {
    public static let name = "kernel-exec-setuid"
    public static let supportedSignatureVariant = "exec-handle-sugid-xnu11417-v1"
    public static let supportedPayloadVariant = "exec-handle-sugid-config-setuid-v1"

    /// `P_SUGID = 0x100`, `VSUID = 0x800` (bit 11), `VSGID = 0x400` (bit 10).
    private static let pSugidMask: UInt32 = 0x100
    private static let vsuidBit: UInt32 = 11
    private static let vsgidBit: UInt32 = 10
    private static let shimWordCount: UInt64 = 75

    public init() {}

    /// Contributes `exec-setuid` records to composite boot plans (`boot-jit`,
    /// `boot-sep`) only when the detected kernel profile explicitly opts in.
    public static func requiredRecords(in image: BinaryImage) throws -> [PatchRecord] {
        guard let profile = KernelResolverProfileRegistry.detect(in: image),
              let selected = profile.variants(for: name)
        else {
            return []
        }
        try validate(selected, profileID: profile.id)
        return try KernelExecSetuidResolver().resolveUnchecked(in: image)
    }

    public func resolve(in image: BinaryImage) throws -> [PatchRecord] {
        if let profile = KernelResolverProfileRegistry.detect(in: image),
           let selected = profile.variants(for: Self.name)
        {
            try Self.validate(selected, profileID: profile.id)
        }
        return try resolveUnchecked(in: image)
    }

    private static func validate(
        _ selected: ResolverVariantProfile,
        profileID: String
    ) throws {
        guard selected.support == .supported,
              selected.signature == supportedSignatureVariant,
              selected.payload == supportedPayloadVariant
        else {
            throw PatchfinderError.unsupportedFirmwareProfile(
                resolver: name,
                profile: profileID,
                variant: selected.signature
            )
        }
    }

    private func resolveUnchecked(in image: BinaryImage) throws -> [PatchRecord] {
        let layout = try MachOLayout(image: image)
        let functionRange = try locateExecHandleSugid(in: image, layout: layout)
        let site = try analyzeExecHandleSugid(in: image, layout: layout, functionRange: functionRange)

        let cave: UInt64
        if let existingCave = site.existingCave {
            cave = existingCave
            let expectedShim = try buildShim(site: site, cave: cave, layout: layout)
            for (index, expectedWord) in expectedShim.enumerated() {
                let actual = try image.readUInt32(at: cave + UInt64(index * 4))
                guard actual == expectedWord else {
                    throw PatchfinderError.noCandidate(
                        "exec_handle_sugid already-applied shim mismatch at word \(index)"
                    )
                }
            }
        } else {
            cave = try resolvePaddingCave(
                anchors: [
                    site.sugidBranchOffset,
                    site.memberBranchOffset,
                    site.kauthCredProcUpdateOffset,
                    site.postMacOffset,
                    site.macTransitionOffset,
                ],
                in: image,
                layout: layout
            )
        }

        let shimWords = try buildShim(site: site, cave: cave, layout: layout)
        let sugidBranchReplacement = try Self.encodeBranch(
            from: site.sugidBranchOffset,
            to: cave,
            link: false,
            layout: layout,
            description: "exec_handle_sugid primary sugid entry to setuid shim"
        )
        let memberBranchReplacement = try Self.encodeBranch(
            from: site.memberBranchOffset,
            to: cave,
            link: false,
            layout: layout,
            description: "exec_handle_sugid member-VSGID entry to setuid shim"
        )

        var records: [PatchRecord] = []
        records.reserveCapacity(Int(Self.shimWordCount) + 2)

        for (index, word) in shimWords.enumerated() {
            records.append(PatchRecord(
                id: "kernel.exec-handle-sugid.setuid-shim.\(index)",
                component: "kernelcache",
                offset: cave + UInt64(index * 4),
                original: UInt32(0),
                replacement: word,
                summary: "Restore CONFIG_SETUID credential update shim in exec_handle_sugid",
                evidence: [
                    "unclaimed zero-filled executable cave in com.apple.kernel __TEXT_EXEC",
                    "calls kauth_cred_proc_update with PACIA-signed stack block implementing VSUID/VSGID model update",
                ]
            ))
        }

        records.append(PatchRecord(
            id: "kernel.exec-handle-sugid.sugid-entry",
            component: "kernelcache",
            offset: site.sugidBranchOffset,
            original: site.stockSugidBranchWord,
            replacement: sugidBranchReplacement,
            summary: "Branch exec_handle_sugid VSUID/non-member-VSGID path to CONFIG_SETUID shim",
            evidence: [
                "follows OSBitAndAtomic(~P_SUGID) and VSUID/VSGID credential check in exec_handle_sugid",
                "preserves leave_sugid_clear=0 and restores mac_transition dispatch after kauth_cred_proc_update",
            ]
        ))

        records.append(PatchRecord(
            id: "kernel.exec-handle-sugid.member-vsgid-entry",
            component: "kernelcache",
            offset: site.memberBranchOffset,
            original: site.stockMemberBranchWord,
            replacement: memberBranchReplacement,
            summary: "Branch exec_handle_sugid member-VSGID path to CONFIG_SETUID shim",
            evidence: [
                "follows cr_groups[0] != va_gid primary-group check with leave_sugid_clear=1",
                "updates egid/svgid via kauth_cred_proc_update while preserving leave_sugid_clear=1",
            ]
        ))

        return records
    }

    // MARK: - Anchor & Function Localization

    private func locateExecHandleSugid(
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> Range<UInt64> {
        let stringHits = image.findAll(utf8: "/dev/null", nulTerminated: true).filter { offset in
            // Require a standalone C string (preceded by NUL or start of image).
            if offset == 0 { return true }
            return (try? image.bytes(at: offset - 1, count: 1).first) == 0
        }
        guard !stringHits.isEmpty else {
            throw PatchfinderError.missingAnchor("/dev/null")
        }

        var execRefs: [UInt64] = []
        for stringOffset in stringHits {
            let refs = try layout.adrpAddReferences(toFileOffset: stringOffset)
            for ref in refs where layout.executableFileRanges.contains(where: { $0.contains(ref.adrpOffset) }) {
                execRefs.append(ref.adrpOffset)
            }
        }

        guard let refOffset = execRefs.only else {
            if execRefs.isEmpty {
                throw PatchfinderError.noCandidate("exec_handle_sugid /dev/null xref")
            }
            throw PatchfinderError.ambiguousCandidate(
                "exec_handle_sugid /dev/null xref",
                offsets: execRefs
            )
        }

        guard let segmentRange = layout.executableFileRanges.first(where: { $0.contains(refOffset) }) else {
            throw PatchfinderError.noCandidate("exec_handle_sugid executable segment")
        }

        guard let entry = ARM64.functionStart(
            beforeOrAt: refOffset,
            in: image,
            layout: layout,
            limit: 0x1000
        ) else {
            throw PatchfinderError.noCandidate("exec_handle_sugid function prologue")
        }

        let nextEntry = ARM64.nextFunctionStart(
            after: refOffset,
            in: image,
            layout: layout,
            limit: 0x1000
        )
        let lower = max(segmentRange.lowerBound, entry)
        let upper = min(segmentRange.upperBound, nextEntry)
        guard lower < upper else {
            throw PatchfinderError.noCandidate("exec_handle_sugid function range")
        }
        return lower..<upper
    }

    // MARK: - Semantic Analysis of exec_handle_sugid()

    private struct SugidSite {
        let procReg: UInt32
        let imgpReg: UInt32
        let vaPtrOff: UInt32
        let vaModeOff: UInt32
        let vaUidOff: UInt32
        let vaGidOff: UInt32
        let crUidOff: UInt32
        let crNgroupsOff: UInt32
        let crGroupsOff: UInt32
        let sugidBranchOffset: UInt64
        let stockSugidBranchWord: UInt32
        let memberBranchOffset: UInt64
        let stockMemberBranchWord: UInt32
        let macTransitionOffset: UInt64
        let postMacOffset: UInt64
        let kauthCredProcUpdateOffset: UInt64
        let existingCave: UInt64?
    }

    private func analyzeExecHandleSugid(
        in image: BinaryImage,
        layout: MachOLayout,
        functionRange: Range<UInt64>
    ) throws -> SugidSite {
        // Step 1: Locate `mov wTmp, #0x100; ldclr wTmp, wTmp, [xFlagPtr]`
        // (`OSBitAndAtomic(~P_SUGID, &p->p_flag)`).
        var clearOffsets: [UInt64] = []
        var cursor = (functionRange.lowerBound + 3) & ~UInt64(3)
        while cursor + 8 <= functionRange.upperBound {
            let w0 = try image.readUInt32(at: cursor)
            let w1 = try image.readUInt32(at: cursor + 4)
            if let mov = Decoded.movz32(w0),
               mov.imm16 == Self.pSugidMask,
               let ldclr = Decoded.ldclr32(w1),
               ldclr.rs == mov.rd
            {
                clearOffsets.append(cursor)
            }
            cursor += 4
        }
        guard let clearOffset = clearOffsets.only else {
            if clearOffsets.isEmpty {
                throw PatchfinderError.noCandidate("exec_handle_sugid P_SUGID atomic clear")
            }
            throw PatchfinderError.ambiguousCandidate(
                "exec_handle_sugid P_SUGID atomic clear",
                offsets: clearOffsets
            )
        }

        // Step 2: Immediately after `ldclr`, match:
        //   ldr  xVa, [xImgp, #vaPtrOff]
        //   ldrh wMode, [xVa, #vaModeOff]
        //   ... (optional adrp) ...
        //   tbz  wMode, #11, <checkVsgid>
        //   ldr  wCurUid, [xCred, #crUidOff]
        //   ldr  wVaUid, [xVa, #vaUidOff]
        //   cmp  wCurUid, wVaUid
        //   b.ne <sugidEntry>
        let vaLoadOffset = clearOffset + 8
        guard vaLoadOffset + 36 <= functionRange.upperBound else {
            throw PatchfinderError.noCandidate("exec_handle_sugid VSUID check")
        }
        guard let vaPtrLoad = Decoded.ldrImm64(try image.readUInt32(at: vaLoadOffset)),
              let vaModeLoad = Decoded.ldrhImm(try image.readUInt32(at: vaLoadOffset + 4)),
              vaModeLoad.rn == vaPtrLoad.rt
        else {
            throw PatchfinderError.noCandidate("exec_handle_sugid origvattr/va_mode load")
        }

        var tbzOffset: UInt64?
        for step in stride(from: UInt64(8), through: 16, by: 4) {
            let w = try image.readUInt32(at: vaLoadOffset + step)
            if let tbz = Decoded.tbz32(w), tbz.rt == vaModeLoad.rt, tbz.bit == Self.vsuidBit {
                tbzOffset = vaLoadOffset + step
                break
            }
        }
        guard let vsuidTbzOffset = tbzOffset,
              let vsuidTbzVA = layout.virtualAddress(forFileOffset: vsuidTbzOffset),
              let checkVsgidVA = ARM64.testBranchTarget(
                  instruction: try image.readUInt32(at: vsuidTbzOffset),
                  at: vsuidTbzVA
              ),
              let checkVsgidOffset = layout.fileOffset(forVirtualAddress: checkVsgidVA),
              functionRange.contains(checkVsgidOffset)
        else {
            throw PatchfinderError.noCandidate("exec_handle_sugid VSUID tbz")
        }

        let bneWord = try image.readUInt32(at: vsuidTbzOffset + 16)
        guard let curUidLoad = Decoded.ldrImm32(try image.readUInt32(at: vsuidTbzOffset + 4)),
              let vaUidLoad = Decoded.ldrImm32(try image.readUInt32(at: vsuidTbzOffset + 8)),
              vaUidLoad.rn == vaPtrLoad.rt,
              Decoded.cmpReg32(try image.readUInt32(at: vsuidTbzOffset + 12)) != nil,
              let bneVA = layout.virtualAddress(forFileOffset: vsuidTbzOffset + 16),
              (bneWord & 0xF) == 0x1, // B.NE
              let bneTargetVA = ARM64.conditionalTarget(instruction: bneWord, at: bneVA),
              let sugidEntryOffset = layout.fileOffset(forVirtualAddress: bneTargetVA),
              functionRange.contains(sugidEntryOffset),
              sugidEntryOffset + 8 <= functionRange.upperBound
        else {
            throw PatchfinderError.noCandidate("exec_handle_sugid VSUID uid comparison")
        }
        let credReg = curUidLoad.rn

        // Step 3: Match the VSGID branch at `checkVsgidOffset`:
        //   tbnz wMode, #10, <checkGidMember>
        // and inside `<checkGidMember>`:
        //   ldrh wNgroups, [xCred, #crNgroupsOff]
        //   cbz  xNgroups, <sugidEntry>
        //   ldr  wVaGid, [xVa, #vaGidOff]
        //   add  xGroups, xCred, #crGroupsOff
        //   ... loop containing `b.eq <memberPrimaryCheck>` ...
        let vsgidTbnzWord = try image.readUInt32(at: checkVsgidOffset)
        guard let vsgidTbnz = Decoded.tbnz32(vsgidTbnzWord),
              vsgidTbnz.rt == vaModeLoad.rt,
              vsgidTbnz.bit == Self.vsgidBit,
              let vsgidTbnzVA = layout.virtualAddress(forFileOffset: checkVsgidOffset),
              let gidMemberVA = ARM64.testBranchTarget(instruction: vsgidTbnzWord, at: vsgidTbnzVA),
              let gidMemberOffset = layout.fileOffset(forVirtualAddress: gidMemberVA),
              gidMemberOffset + 40 <= functionRange.upperBound
        else {
            throw PatchfinderError.noCandidate("exec_handle_sugid VSGID tbnz")
        }

        guard let ngroupsLoad = Decoded.ldrhImm(try image.readUInt32(at: gidMemberOffset)),
              ngroupsLoad.rn == credReg,
              let vaGidLoad = Decoded.ldrImm32(try image.readUInt32(at: gidMemberOffset + 8)),
              vaGidLoad.rn == vaPtrLoad.rt,
              let groupsAdd = Decoded.addImm64(try image.readUInt32(at: gidMemberOffset + 12)),
              groupsAdd.rn == credReg
        else {
            throw PatchfinderError.noCandidate("exec_handle_sugid VSGID cr_groups/va_gid loads")
        }

        // Verify `struct posix_cred` layout invariants before trusting derived offsets:
        // cr_uid (+0), cr_ruid (+4), cr_svuid (+8), cr_ngroups (+12), cr_groups[16] (+16..+80).
        guard ngroupsLoad.byteOffset == curUidLoad.byteOffset + 12,
              groupsAdd.imm12 == curUidLoad.byteOffset + 16
        else {
            throw PatchfinderError.noCandidate("exec_handle_sugid posix_cred layout mismatch")
        }

        // Find the `b.eq <memberPrimaryCheck>` inside the cr_groups membership loop.
        var memberCheckOffset: UInt64?
        var loopCursor = gidMemberOffset + 16
        while loopCursor < sugidEntryOffset {
            let w = try image.readUInt32(at: loopCursor)
            if let va = layout.virtualAddress(forFileOffset: loopCursor),
               (w & 0xF) == 0x0, // B.EQ
               let targetVA = ARM64.conditionalTarget(instruction: w, at: va),
               let targetOff = layout.fileOffset(forVirtualAddress: targetVA),
               functionRange.contains(targetOff)
            {
                memberCheckOffset = targetOff
                break
            }
            loopCursor += 4
        }
        guard let memberPrimaryOffset = memberCheckOffset,
              memberPrimaryOffset + 24 <= functionRange.upperBound
        else {
            throw PatchfinderError.noCandidate("exec_handle_sugid member-VSGID check target")
        }

        // Step 4: Verify `<sugidEntry>` (`mov w22, #0; cbz w0, <postMac>` or `b <cave>`)
        // and `<memberPrimaryOffset>` (`ldr; cmp; b.eq; mov w22, #1; cbnz w0, <macTrans> or b <cave>; b <postMac>`).
        guard let leaveClearZero = Decoded.movz32(try image.readUInt32(at: sugidEntryOffset)),
              leaveClearZero.imm16 == 0
        else {
            throw PatchfinderError.noCandidate("exec_handle_sugid leave_sugid_clear=0")
        }
        let leaveClearReg = leaveClearZero.rd
        let sugidBranchOffset = sugidEntryOffset + 4
        let macTransitionOffset = sugidEntryOffset + 8

        let memberMovOffset = memberPrimaryOffset + 12
        guard let leaveClearOne = Decoded.movz32(try image.readUInt32(at: memberMovOffset)),
              leaveClearOne.rd == leaveClearReg,
              leaveClearOne.imm16 == 1
        else {
            throw PatchfinderError.noCandidate("exec_handle_sugid leave_sugid_clear=1")
        }
        let memberBranchOffset = memberMovOffset + 4
        let memberFallthroughBranchOffset = memberMovOffset + 8

        guard let memberFallthroughVA = layout.virtualAddress(forFileOffset: memberFallthroughBranchOffset),
              let postMacVA = ARM64.directBranchTarget(
                  instruction: try image.readUInt32(at: memberFallthroughBranchOffset),
                  at: memberFallthroughVA
              ),
              let postMacOffset = layout.fileOffset(forVirtualAddress: postMacVA),
              postMacOffset > macTransitionOffset,
              functionRange.contains(postMacOffset)
        else {
            throw PatchfinderError.noCandidate("exec_handle_sugid post-MAC target")
        }

        // Reconstruct the exact stock branch instructions from the verified targets.
        let stockSugidBranchWord = try Self.encodeCbz32(
            reg: 0,
            nonZero: false,
            from: sugidBranchOffset,
            to: postMacOffset,
            layout: layout,
            description: "stock cbz w0, <postMac>"
        )
        let stockMemberBranchWord = try Self.encodeCbz32(
            reg: 0,
            nonZero: true,
            from: memberBranchOffset,
            to: macTransitionOffset,
            layout: layout,
            description: "stock cbnz w0, <macTransition>"
        )

        let actualSugidBranch = try image.readUInt32(at: sugidBranchOffset)
        let actualMemberBranch = try image.readUInt32(at: memberBranchOffset)
        let existingCave: UInt64?

        if actualSugidBranch == stockSugidBranchWord && actualMemberBranch == stockMemberBranchWord {
            existingCave = nil
        } else if let sugidVA = layout.virtualAddress(forFileOffset: sugidBranchOffset),
                  let memberVA = layout.virtualAddress(forFileOffset: memberBranchOffset),
                  let caveVA1 = ARM64.directBranchTarget(instruction: actualSugidBranch, at: sugidVA),
                  let caveVA2 = ARM64.directBranchTarget(instruction: actualMemberBranch, at: memberVA),
                  caveVA1 == caveVA2,
                  let caveOff = layout.fileOffset(forVirtualAddress: caveVA1),
                  try normalKernelExecutableRanges(in: image, layout: layout).contains(where: {
                      $0.lowerBound <= caveOff && caveOff + Self.shimWordCount * 4 <= $0.upperBound
                  })
        {
            existingCave = caveOff
        } else {
            throw PatchfinderError.noCandidate("exec_handle_sugid branch sites (neither stock nor already applied)")
        }

        // Step 5: Locate `kauth_cred_proc_update()` inside `<macTransitionOffset>..<postMacOffset>`:
        //   mov x0, xProc
        //   mov w1, #0
        //   bl  <kauth_cred_proc_update>
        var procUpdateCalls: [(procReg: UInt32, target: UInt64)] = []
        var macCursor = macTransitionOffset
        while macCursor + 12 <= postMacOffset {
            let w0 = try image.readUInt32(at: macCursor)
            let w1 = try image.readUInt32(at: macCursor + 4)
            let w2 = try image.readUInt32(at: macCursor + 8)
            if let movProc = Decoded.movReg64(w0), movProc.rd == 0,
               let movZero = Decoded.movz32(w1), movZero.rd == 1, movZero.imm16 == 0,
               let callVA = layout.virtualAddress(forFileOffset: macCursor + 8),
               let targetVA = ARM64.branchLinkTarget(instruction: w2, at: callVA),
               let targetOff = layout.fileOffset(forVirtualAddress: targetVA),
               layout.executableFileRanges.contains(where: { $0.contains(targetOff) })
            {
                procUpdateCalls.append((movProc.rm, targetOff))
            }
            macCursor += 4
        }
        guard let procUpdate = procUpdateCalls.only else {
            if procUpdateCalls.isEmpty {
                throw PatchfinderError.noCandidate("exec_handle_sugid kauth_cred_proc_update call")
            }
            throw PatchfinderError.ambiguousCandidate(
                "exec_handle_sugid kauth_cred_proc_update call",
                offsets: procUpdateCalls.map(\.target)
            )
        }

        // `procReg` and `imgpReg` must be callee-saved GPRs (x19..x28) so they
        // survive across `kauth_cred_proc_update` and are available in the shim.
        guard procUpdate.procReg >= 19 && procUpdate.procReg <= 28,
              vaPtrLoad.rn >= 19 && vaPtrLoad.rn <= 28
        else {
            throw PatchfinderError.noCandidate("exec_handle_sugid callee-saved proc/imgp registers")
        }

        return SugidSite(
            procReg: procUpdate.procReg,
            imgpReg: vaPtrLoad.rn,
            vaPtrOff: vaPtrLoad.byteOffset,
            vaModeOff: vaModeLoad.byteOffset,
            vaUidOff: vaUidLoad.byteOffset,
            vaGidOff: vaGidLoad.byteOffset,
            crUidOff: curUidLoad.byteOffset,
            crNgroupsOff: ngroupsLoad.byteOffset,
            crGroupsOff: groupsAdd.imm12,
            sugidBranchOffset: sugidBranchOffset,
            stockSugidBranchWord: stockSugidBranchWord,
            memberBranchOffset: memberBranchOffset,
            stockMemberBranchWord: stockMemberBranchWord,
            macTransitionOffset: macTransitionOffset,
            postMacOffset: postMacOffset,
            kauthCredProcUpdateOffset: procUpdate.target,
            existingCave: existingCave
        )
    }

    // MARK: - Shim Construction (75 ARM64e Instructions)

    /// Builds the 75-word (300-byte) ARM64e shim + PAC-signed derive callback.
    ///
    /// - `[0..16]`:  `sugid_shim`: allocates a `0x50`-byte stack frame, saves
    ///   `x29/x30` and `w0` (`mac_transition`), builds a stack block with
    ///   `block->invoke = pacia(sugid_derive_cb, &block->invoke)` and
    ///   `block+0x18 = imgp->ip_origvattr`, calls
    ///   `kauth_cred_proc_update(p, PROC_SETTOKEN_NONE, &block)`, restores
    ///   `w0` and the frame, and dispatches to `<postMac>` or `<macTransition>`.
    /// - `[17..74]`: `sugid_derive_cb(block=x0, cur_cred=x1, model=x2)`:
    ///   leaf callback (`pacibsp` / `retab`) using only caller-saved registers
    ///   `x0, x7..x15`. Implements XNU's `kauth_cred_model_setresuid` (for
    ///   `VSUID`) and `kauth_cred_model_setresgid` + `kauth_cred_change_egid`
    ///   (for `VSGID`) directly on `model->cr_posix`.
    private func buildShim(
        site: SugidSite,
        cave: UInt64,
        layout: MachOLayout
    ) throws -> [UInt32] {
        let crUid = site.crUidOff
        let crSvuid = crUid + 8
        let crNgroups = site.crNgroupsOff
        let crGroups = site.crGroupsOff
        let crSvgid = crGroups + 0x44
        let crGmuid = crGroups + 0x48
        let crFlags = crGroups + 0x4c

        let blProcUpdate = try Self.encodeBranch(
            from: cave + 11 * 4,
            to: site.kauthCredProcUpdateOffset,
            link: true,
            layout: layout,
            description: "sugid shim bl kauth_cred_proc_update"
        )
        let bPostMac = try Self.encodeBranch(
            from: cave + 15 * 4,
            to: site.postMacOffset,
            link: false,
            layout: layout,
            description: "sugid shim b postMac"
        )
        let bMacTransition = try Self.encodeBranch(
            from: cave + 16 * 4,
            to: site.macTransitionOffset,
            link: false,
            layout: layout,
            description: "sugid shim b macTransition"
        )

        let words: [UInt32] = [
            // --- sugid_shim [0..16] ---
            0xA9BB_7BFD,                                         // [0]  stp   x29, x30, [sp, #-0x50]!
            0xB900_13E0,                                         // [1]  str   w0, [sp, #0x10]
            0xA902_7FFF,                                         // [2]  stp   xzr, xzr, [sp, #0x20]
            Encoded.ldrImm64(rt: 9, rn: site.imgpReg, byteOffset: site.vaPtrOff), // [3] ldr x9, [xImgp, #vaPtrOff]
            0x1000_01B0,                                         // [4]  adr   x16, .+0x34 (word [17] sugid_derive_cb)
            0x9100_C3EF,                                         // [5]  add   x15, sp, #0x30 (&block->invoke)
            0xDAC1_01F0,                                         // [6]  pacia x16, x15
            0xA903_27F0,                                         // [7]  stp   x16, x9, [sp, #0x30]
            Encoded.movReg64(rd: 0, rm: site.procReg),           // [8]  mov   x0, xProc
            0x5280_0001,                                         // [9]  mov   w1, #0 (PROC_SETTOKEN_NONE)
            0x9100_83E2,                                         // [10] add   x2, sp, #0x20 (&block)
            blProcUpdate,                                        // [11] bl    kauth_cred_proc_update
            0xB940_13E0,                                         // [12] ldr   w0, [sp, #0x10]
            0xA8C5_7BFD,                                         // [13] ldp   x29, x30, [sp], #0x50
            0x3500_0040,                                         // [14] cbnz  w0, .+8 (word [16])
            bPostMac,                                            // [15] b     <postMac>
            bMacTransition,                                      // [16] b     <macTransition>

            // --- sugid_derive_cb [17..74] ---
            0xD503_237F,                                         // [17] pacibsp
            0xF940_0C09,                                         // [18] ldr   x9, [x0, #0x18] (origvattr)
            Encoded.ldrhImm(rt: 10, rn: 9, byteOffset: site.vaModeOff), // [19] ldrh w10, [x9, #vaModeOff]
            0x5280_0000,                                         // [20] mov   w0, #0 (updated = false)

            // VSUID (bit 11): cr_uid, cr_svuid, cr_gmuid = -1, cr_flags |= CRF_NOMEMBERD
            0x3658_02AA,                                         // [21] tbz   w10, #11, word [42] (check_vsgid)
            Encoded.ldrImm32(rt: 11, rn: 9, byteOffset: site.vaUidOff), // [22] ldr w11, [x9, #vaUidOff]
            Encoded.ldrImm32(rt: 12, rn: 2, byteOffset: crUid),  // [23] ldr   w12, [x2, #crUid]
            0x6B0B_019F,                                         // [24] cmp   w12, w11
            0x5400_0060,                                         // [25] b.eq  word [28]
            Encoded.strImm32(rt: 11, rn: 2, byteOffset: crUid),  // [26] str   w11, [x2, #crUid]
            0x5280_0020,                                         // [27] mov   w0, #1
            Encoded.ldrImm32(rt: 12, rn: 2, byteOffset: crSvuid),// [28] ldr   w12, [x2, #crSvuid]
            0x6B0B_019F,                                         // [29] cmp   w12, w11
            0x5400_0060,                                         // [30] b.eq  word [33]
            Encoded.strImm32(rt: 11, rn: 2, byteOffset: crSvuid),// [31] str   w11, [x2, #crSvuid]
            0x5280_0020,                                         // [32] mov   w0, #1
            Encoded.ldrImm32(rt: 12, rn: 2, byteOffset: crGmuid),// [33] ldr   w12, [x2, #crGmuid]
            0x3100_059F,                                         // [34] cmn   w12, #1 (KAUTH_UID_NONE)
            0x5400_00E0,                                         // [35] b.eq  word [42]
            0x1280_000C,                                         // [36] mov   w12, #-1
            Encoded.strImm32(rt: 12, rn: 2, byteOffset: crGmuid),// [37] str   w12, [x2, #crGmuid]
            Encoded.ldrImm32(rt: 13, rn: 2, byteOffset: crFlags),// [38] ldr   w13, [x2, #crFlags]
            0x3200_01AD,                                         // [39] orr   w13, w13, #1 (CRF_NOMEMBERD)
            Encoded.strImm32(rt: 13, rn: 2, byteOffset: crFlags),// [40] str   w13, [x2, #crFlags]
            0x5280_0020,                                         // [41] mov   w0, #1

            // VSGID (bit 10): change_egid + cr_svgid
            0x3650_040A,                                         // [42] tbz   w10, #10, word [74] (retab)
            Encoded.ldrImm32(rt: 11, rn: 9, byteOffset: site.vaGidOff), // [43] ldr w11, [x9, #vaGidOff]
            Encoded.ldrImm32(rt: 12, rn: 2, byteOffset: crGroups),// [44] ldr  w12, [x2, #crGroups] (old_egid)
            0x6B0B_019F,                                         // [45] cmp   w12, w11
            0x5400_02E0,                                         // [46] b.eq  word [69] (vsgid_svgid)
            Encoded.ldrhImm(rt: 13, rn: 2, byteOffset: crNgroups),// [47] ldrh w13, [x2, #crNgroups]
            0x5280_002E,                                         // [48] mov   w14, #1 (i = 1)
            0x5280_002F,                                         // [49] mov   w15, #1 (displaced = 1)
            Encoded.addImm64(rd: 8, rn: 2, imm12: crGroups),     // [50] add   x8, x2, #crGroups
            0x6B0D_01DF,                                         // [51] cmp   w14, w13
            0x5400_012A,                                         // [52] b.ge  word [61] (vsgid_store_egid)
            0xB86E_7907,                                         // [53] ldr   w7, [x8, x14, lsl #2]
            0x6B0B_00FF,                                         // [54] cmp   w7, w11
            0x5400_0081,                                         // [55] b.ne  word [59] (vsgid_next)
            0xB82E_790C,                                         // [56] str   w12, [x8, x14, lsl #2]
            0x5280_000F,                                         // [57] mov   w15, #0 (displaced = 0)
            0x1400_0003,                                         // [58] b     word [61] (vsgid_store_egid)
            0x1100_05CE,                                         // [59] add   w14, w14, #1
            0x17FF_FFF7,                                         // [60] b     word [51] (vsgid_loop)
            Encoded.strImm32(rt: 11, rn: 2, byteOffset: crGroups),// [61] str  w11, [x2, #crGroups]
            0x5280_0020,                                         // [62] mov   w0, #1
            0x3400_00CF,                                         // [63] cbz   w15, word [69] (vsgid_svgid)
            Encoded.ldrImm32(rt: 13, rn: 2, byteOffset: crFlags),// [64] ldr   w13, [x2, #crFlags]
            0x3200_01AD,                                         // [65] orr   w13, w13, #1 (CRF_NOMEMBERD)
            Encoded.strImm32(rt: 13, rn: 2, byteOffset: crFlags),// [66] str   w13, [x2, #crFlags]
            0x1280_000C,                                         // [67] mov   w12, #-1
            Encoded.strImm32(rt: 12, rn: 2, byteOffset: crGmuid),// [68] str   w12, [x2, #crGmuid]
            Encoded.ldrImm32(rt: 12, rn: 2, byteOffset: crSvgid),// [69] ldr   w12, [x2, #crSvgid]
            0x6B0B_019F,                                         // [70] cmp   w12, w11
            0x5400_0060,                                         // [71] b.eq  word [74] (retab)
            Encoded.strImm32(rt: 11, rn: 2, byteOffset: crSvgid),// [72] str   w11, [x2, #crSvgid]
            0x5280_0020,                                         // [73] mov   w0, #1
            0xD65F_0FFF,                                         // [74] retab
        ]
        precondition(UInt64(words.count) == Self.shimWordCount)
        return words
    }

    // MARK: - Padding Cave Allocation

    /// Claims the tail of the largest unclaimed zero-filled executable padding
    /// run in `com.apple.kernel` `__TEXT_EXEC` so it never lands in `__PPLTEXT`
    /// and never collides with smallest-first cave allocators (`Valeria`,
    /// `AKS selector-7 passthrough`, etc.).
    private func resolvePaddingCave(
        anchors: [UInt64],
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> UInt64 {
        let executableRanges = try normalKernelExecutableRanges(in: image, layout: layout)
        var candidates: [(offset: UInt64, words: UInt64)] = []
        let minimumWords = Self.shimWordCount + 16 // leave >= 64B guard slack before the shim

        for range in executableRanges {
            var offset = (range.lowerBound + 3) & ~UInt64(3)
            var runStart: UInt64?
            while offset + 4 <= range.upperBound {
                if try image.readUInt32(at: offset) == 0 {
                    if runStart == nil { runStart = offset }
                } else {
                    if let start = runStart {
                        let words = (offset - start) / 4
                        if words >= minimumWords, start > range.lowerBound {
                            candidates.append((start, words))
                        }
                    }
                    runStart = nil
                }
                offset += 4
            }
            if let start = runStart {
                let words = (offset - start) / 4
                if words >= minimumWords, start > range.lowerBound {
                    candidates.append((start, words))
                }
            }
        }

        // Largest-first so we pick a different run from smallest-first resolvers.
        candidates.sort { $0.words == $1.words ? $0.offset > $1.offset : $0.words > $1.words }

        for candidate in candidates {
            let cave = candidate.offset + (candidate.words - Self.shimWordCount) * 4
            let reserved = cave..<(cave + Self.shimWordCount * 4)
            let reachable = anchors.allSatisfy { anchor in
                (try? Self.encodeBranch(
                    from: anchor,
                    to: cave,
                    link: false,
                    layout: layout,
                    description: "reachability check"
                )) != nil
            }
            guard reachable else { continue }
            if try isUnclaimedCave(reserved, in: image, layout: layout) {
                return cave
            }
        }
        throw PatchfinderError.noCandidate("reachable unclaimed padding cave for exec_handle_sugid setuid shim")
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
                let initProt = try image.readUInt32(at: innerOffset + 60)
                if (initProt & 0x4) != 0 && segName == "__TEXT_EXEC" && fileSize > 0 {
                    ranges.append(fileOff..<(fileOff + fileSize))
                }
            }
            innerOffset += cmdSize
        }
        return ranges.isEmpty ? layout.executableFileRanges : ranges
    }

    private func isUnclaimedCave(
        _ reserved: Range<UInt64>,
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> Bool {
        for range in layout.executableFileRanges {
            var offset = (range.lowerBound + 3) & ~UInt64(3)
            while offset + 4 <= range.upperBound {
                let word = try image.readUInt32(at: offset)
                if let va = layout.virtualAddress(forFileOffset: offset) {
                    if let targetVA = ARM64.directBranchTarget(instruction: word, at: va)
                        ?? ARM64.branchLinkTarget(instruction: word, at: va),
                       let targetOff = layout.fileOffset(forVirtualAddress: targetVA),
                       reserved.contains(targetOff)
                    {
                        return false
                    }
                }
                offset += 4
            }
        }
        return true
    }

    // MARK: - Branch & Instruction Encoders/Decoders

    private static func encodeBranch(
        from source: UInt64,
        to destination: UInt64,
        link: Bool,
        layout: MachOLayout,
        description: String
    ) throws -> UInt32 {
        guard let srcVA = layout.virtualAddress(forFileOffset: source),
              let dstVA = layout.virtualAddress(forFileOffset: destination)
        else {
            throw PatchfinderError.invalidPatch(id: name, reason: "branch out of range: \(description)")
        }
        let delta = Int64(bitPattern: dstVA &- srcVA)
        guard delta % 4 == 0 else {
            throw PatchfinderError.invalidPatch(id: name, reason: "unaligned branch: \(description)")
        }
        let imm26 = delta >> 2
        guard imm26 >= -(1 << 25), imm26 < (1 << 25) else {
            throw PatchfinderError.invalidPatch(id: name, reason: "branch out of range: \(description)")
        }
        let opcode: UInt32 = link ? 0x9400_0000 : 0x1400_0000
        return opcode | UInt32(bitPattern: Int32(imm26)) & 0x03FF_FFFF
    }

    private static func encodeCbz32(
        reg: UInt32,
        nonZero: Bool,
        from source: UInt64,
        to destination: UInt64,
        layout: MachOLayout,
        description: String
    ) throws -> UInt32 {
        guard let srcVA = layout.virtualAddress(forFileOffset: source),
              let dstVA = layout.virtualAddress(forFileOffset: destination)
        else {
            throw PatchfinderError.invalidPatch(id: name, reason: "cbz out of range: \(description)")
        }
        let delta = Int64(bitPattern: dstVA &- srcVA)
        guard delta % 4 == 0 else {
            throw PatchfinderError.invalidPatch(id: name, reason: "unaligned cbz: \(description)")
        }
        let imm19 = delta >> 2
        guard imm19 >= -(1 << 18), imm19 < (1 << 18) else {
            throw PatchfinderError.invalidPatch(id: name, reason: "cbz out of range: \(description)")
        }
        let opcode: UInt32 = nonZero ? 0x3500_0000 : 0x3400_0000
        return opcode | ((UInt32(bitPattern: Int32(imm19)) & 0x7FFFF) << 5) | (reg & 0x1F)
    }

    private enum Encoded {
        static func ldrImm64(rt: UInt32, rn: UInt32, byteOffset: UInt32) -> UInt32 {
            precondition(byteOffset % 8 == 0 && (byteOffset / 8) < 0x1000)
            return 0xF940_0000 | ((byteOffset / 8) << 10) | ((rn & 0x1F) << 5) | (rt & 0x1F)
        }

        static func ldrImm32(rt: UInt32, rn: UInt32, byteOffset: UInt32) -> UInt32 {
            precondition(byteOffset % 4 == 0 && (byteOffset / 4) < 0x1000)
            return 0xB940_0000 | ((byteOffset / 4) << 10) | ((rn & 0x1F) << 5) | (rt & 0x1F)
        }

        static func strImm32(rt: UInt32, rn: UInt32, byteOffset: UInt32) -> UInt32 {
            precondition(byteOffset % 4 == 0 && (byteOffset / 4) < 0x1000)
            return 0xB900_0000 | ((byteOffset / 4) << 10) | ((rn & 0x1F) << 5) | (rt & 0x1F)
        }

        static func ldrhImm(rt: UInt32, rn: UInt32, byteOffset: UInt32) -> UInt32 {
            precondition(byteOffset % 2 == 0 && (byteOffset / 2) < 0x1000)
            return 0x7940_0000 | ((byteOffset / 2) << 10) | ((rn & 0x1F) << 5) | (rt & 0x1F)
        }

        static func addImm64(rd: UInt32, rn: UInt32, imm12: UInt32) -> UInt32 {
            precondition(imm12 < 0x1000)
            return 0x9100_0000 | (imm12 << 10) | ((rn & 0x1F) << 5) | (rd & 0x1F)
        }

        static func movReg64(rd: UInt32, rm: UInt32) -> UInt32 {
            0xAA00_03E0 | ((rm & 0x1F) << 16) | (rd & 0x1F)
        }
    }

    private enum Decoded {
        static func movz32(_ word: UInt32) -> (rd: UInt32, imm16: UInt32)? {
            guard (word & 0xFFE0_0000) == 0x5280_0000 else { return nil }
            let rd = word & 0x1F
            guard rd < 31 else { return nil }
            return (rd, (word >> 5) & 0xFFFF)
        }

        /// `LDCLR[A][L] Ws, Wt, [Xn]`: `size=10, 111, V=0, 00, A, R, 1, Rs, 0, opc=001, 00, Rn, Rt`.
        static func ldclr32(_ word: UInt32) -> (rs: UInt32, rn: UInt32, rt: UInt32)? {
            guard (word & 0xFF20_FC00) == 0xB820_1000 else { return nil }
            return ((word >> 16) & 0x1F, (word >> 5) & 0x1F, word & 0x1F)
        }

        static func ldrImm64(_ word: UInt32) -> (rt: UInt32, rn: UInt32, byteOffset: UInt32)? {
            guard (word & 0xFFC0_0000) == 0xF940_0000 else { return nil }
            let rt = word & 0x1F
            let rn = (word >> 5) & 0x1F
            guard rt < 31, rn < 31 else { return nil }
            return (rt, rn, ((word >> 10) & 0xFFF) * 8)
        }

        static func ldrImm32(_ word: UInt32) -> (rt: UInt32, rn: UInt32, byteOffset: UInt32)? {
            guard (word & 0xFFC0_0000) == 0xB940_0000 else { return nil }
            let rt = word & 0x1F
            let rn = (word >> 5) & 0x1F
            guard rt < 31, rn < 31 else { return nil }
            return (rt, rn, ((word >> 10) & 0xFFF) * 4)
        }

        static func ldrhImm(_ word: UInt32) -> (rt: UInt32, rn: UInt32, byteOffset: UInt32)? {
            guard (word & 0xFFC0_0000) == 0x7940_0000 else { return nil }
            let rt = word & 0x1F
            let rn = (word >> 5) & 0x1F
            guard rt < 31, rn < 31 else { return nil }
            return (rt, rn, ((word >> 10) & 0xFFF) * 2)
        }

        static func addImm64(_ word: UInt32) -> (rd: UInt32, rn: UInt32, imm12: UInt32)? {
            guard (word & 0xFFC0_0000) == 0x9100_0000 else { return nil }
            let rd = word & 0x1F
            let rn = (word >> 5) & 0x1F
            guard rd < 31, rn < 31 else { return nil }
            return (rd, rn, (word >> 10) & 0xFFF)
        }

        static func movReg64(_ word: UInt32) -> (rd: UInt32, rm: UInt32)? {
            guard (word & 0xFFE0_FFE0) == 0xAA00_03E0 else { return nil }
            let rd = word & 0x1F
            let rm = (word >> 16) & 0x1F
            guard rd < 31, rm < 31 else { return nil }
            return (rd, rm)
        }

        /// `CMP Wn, Wm` (`SUBS WZR, Wn, Wm`): `0x6B00_001F` with LSL #0.
        static func cmpReg32(_ word: UInt32) -> (rn: UInt32, rm: UInt32)? {
            guard (word & 0xFFE0_FC1F) == 0x6B00_001F else { return nil }
            return ((word >> 5) & 0x1F, (word >> 16) & 0x1F)
        }

        static func tbz32(_ word: UInt32) -> (rt: UInt32, bit: UInt32)? {
            guard (word & 0xFF00_0000) == 0x3600_0000 else { return nil }
            let rt = word & 0x1F
            guard rt < 31 else { return nil }
            return (rt, (word >> 19) & 0x1F)
        }

        static func tbnz32(_ word: UInt32) -> (rt: UInt32, bit: UInt32)? {
            guard (word & 0xFF00_0000) == 0x3700_0000 else { return nil }
            let rt = word & 0x1F
            guard rt < 31 else { return nil }
            return (rt, (word >> 19) & 0x1F)
        }
    }
}

private extension Collection {
    var only: Element? { count == 1 ? first : nil }
}
