import Foundation

/// Restores entitlement-checked `Sandbox.kext` `mpo_priv_grant` evaluation on
/// `22H390` (`xnu-11417`) when `KernelHybridSandboxResolver` redirects central
/// Seatbelt `eval` to return `SB_ALLOW` (`0`).
///
/// ## Root cause (`22H390` `Sandbox.kext`)
/// `KernelHybridSandboxResolver`'s `eval-allow` patch causes `eval` to return
/// `x0 = 0` (`SB_ALLOW`, bit 33 = `0`). Of all 172 callers of `eval` /
/// `eval_wrapper` in `22H390`, `mpo_priv_grant` is the **only** caller that
/// requires bit 33 (`SB_GRANT = 0x200000000`):
/// ```asm
///   str  w1, [sp, #0xf0]       ; ctx.priv_id = priv
///   mov  x2, sp
///   mov  w1, #0xb3             ; system-privilege
///   bl   eval_wrapper          ; returns 0 under eval-allow!
///   tst  x0, #0x200000000      ; SB_GRANT (bit 33)
///   cset w0, eq                ; returns EPERM (1) for every uid != 0!
/// ```
/// Because `priv_check_cred` only bypasses `mac_priv_grant` when `uid == 0`,
/// every non-root `24B156` daemon loses all kernel privileges (observed in
/// `terminusd`, `trustd`, `CommCenter`, `mDNSResponder`, `audiomxd`,
/// `sharingd`, `appstored`, `securityd`, and `cameracaptured`).
///
/// ## Entitlement-preserving compatibility shim
/// Rather than unconditionally returning `0` from `mpo_priv_grant` (which would
/// grant every kernel privilege to unentitled processes), this resolver:
/// 1. Semantically parses the `22H390` `Sandbox.kext` compiled
///    `system-privilege` decision tree (`filter 0x2a`, `privilege-id`) and
///    verifies every entitlement string record (`filter 0x57`) in the binary.
/// 2. Emits a compact trampoline in `com.apple.kernel` `__TEXT_EXEC` padding
///    (`headSlackWords = 1536`, `tailReserveWords = 1024`, strictly disjoint
///    from `Sysctl`@64, `IOMFB`@256, `HIDEvent`@512, `IOGPU`@1024, and
///    tail-allocated caves).
/// 3. Replaces only the single `BL eval_wrapper` instruction inside
///    `mpo_priv_grant` with `BL <cave>`. The cave guards `cred == NULL` /
///    `(kauth_cred_t)-1`, looks up `priv_id` in the verified table, invokes
///    `Sandbox`'s own AMFI entitlement lookup helper + `OSBoolean::isTrue()`
///    check + `OSObject::release()`, and returns `0x200000000` (`SB_GRANT`)
///    **only** when the caller holds that exact entitlement as boolean `true`,
///    returning `0` (`EPERM`) otherwise.
public struct KernelHybridPrivGrantResolver: Sendable {
    public static let name = "kernel-hybrid-priv-grant"

    /// Distinct head slack (`1536` words = `0x1800` bytes) and tail reserve
    /// (`1024` words = `0x1000` bytes) so this cave stays strictly disjoint
    /// from `KernelHybridSysctlResolver` (`64`), `KernelHybridIOMFBResolver`
    /// (`256`), `KernelHybridHIDEventResolver` (`512`, `169` words),
    /// `KernelHybridIOGPUResolver` (`1024`, `41` words), and tail-allocated
    /// caves (`exec-handle-sugid`).
    private static let headSlackWords: UInt64 = 1536
    private static let tailReserveWords: UInt64 = 1024
    private static let codeWordCount = 36

    private static let systemPrivilegeOpID: UInt32 = 0xB3
    private static let sbGrantBitmaskWord: UInt32 = 0xD2C0_0040 // movz x0, #0x2, lsl #32
    private static let tstX0Bit33: UInt32 = 0xF25F_001F         // tst x0, #0x200000000
    private static let csetW0Eq: UInt32 = 0x1A9F_17E0           // cset w0, eq
    private static let strW1SpF0: UInt32 = 0xB900_F3E1          // str w1, [sp, #0xf0]
    private static let movX2Sp: UInt32 = 0x9100_03E2            // mov x2, sp
    private static let movW1OpB3: UInt32 = 0x5280_1661          // mov w1, #0xb3

    private static let anchorPrivIDs: Set<UInt16> = [1000, 6000, 6001, 10001, 10004, 14006]

    public init() {}

    public func resolve(in image: BinaryImage) throws -> [PatchRecord] {
        let layout = try MachOLayout(image: image)
        let site = try locatePrivGrantSite(in: image, layout: layout)
        let helpers = try locateSandboxHelpers(site: site, in: image, layout: layout)
        let table = try extractPrivilegeTable(in: image, layout: layout)

        let shimWordsCount = UInt64(Self.codeWordCount + (table.count + 1) * 2)
        let cave: UInt64
        let originalBLWord: UInt32
        let evalWrapperDesc: String

        if let existingCave = site.existingCave {
            cave = existingCave
            let expectedShim = try buildShim(
                cave: cave,
                table: table,
                helpers: helpers,
                layout: layout
            )
            guard expectedShim.count == Int(shimWordsCount) else {
                throw PatchfinderError.invalidFixture("priv-grant shim size mismatch")
            }
            for (index, expectedWord) in expectedShim.enumerated() {
                let actual = try image.readUInt32(at: cave + UInt64(index * 4))
                guard actual == expectedWord else {
                    throw PatchfinderError.noCandidate(
                        "Sandbox mpo_priv_grant already-applied shim mismatch at word \(index)"
                    )
                }
            }
            let evalWrapper = try recoverEvalWrapper(
                in: site.sandboxExecRange,
                excluding: site.mpoPrivGrantEntry,
                image: image,
                layout: layout
            )
            originalBLWord = try Self.encodeDirectBranch(
                from: site.callSiteOffset,
                to: evalWrapper,
                link: true,
                layout: layout,
                description: "stock bl eval_wrapper"
            )
            evalWrapperDesc = evalWrapper.hex
        } else {
            cave = try resolvePaddingCave(
                callSiteOffset: site.callSiteOffset,
                table: table,
                helpers: helpers,
                shimWordCount: shimWordsCount,
                in: image,
                layout: layout
            )
            originalBLWord = site.currentCallWord
            evalWrapperDesc = site.stockCallTarget?.hex ?? "unknown"
        }

        let shimWords = try buildShim(
            cave: cave,
            table: table,
            helpers: helpers,
            layout: layout
        )
        let hookBL = try Self.encodeDirectBranch(
            from: site.callSiteOffset,
            to: cave,
            link: true,
            layout: layout,
            description: "mpo_priv_grant bl -> entitlement cave"
        )

        var records: [PatchRecord] = []
        records.reserveCapacity(shimWords.count - 1)
        // Omit the trailing `{0, 0}` sentinel pair from PatchRecords (zero-to-zero
        // records would report `.applied` instead of `.alreadyApplied` on re-apply),
        // while keeping both zero words reserved in `shimWordsCount` and verified above.
        for (index, word) in shimWords.dropLast(2).enumerated() {
            records.append(PatchRecord(
                id: "kernel.hybrid-priv-grant.shim.\(index)",
                component: "kernelcache",
                offset: cave + UInt64(index * 4),
                original: UInt32(0),
                replacement: word,
                summary: "Entitlement-checked Sandbox mpo_priv_grant trampoline word",
                evidence: [
                    "com.apple.kernel __TEXT_EXEC cave @ \(cave.hex)",
                    "table entries=\(table.count) word \(index)/\(shimWords.count - 2)",
                ]
            ))
        }
        records.append(PatchRecord(
            id: "kernel.hybrid-priv-grant.hook",
            component: "kernelcache",
            offset: site.callSiteOffset,
            original: originalBLWord,
            replacement: hookBL,
            summary: "Route Sandbox mpo_priv_grant through entitlement-checking SB_GRANT trampoline",
            evidence: [
                "mpo_priv_grant @ \(site.mpoPrivGrantEntry.hex), bl @ \(site.callSiteOffset.hex)",
                "eval_wrapper @ \(evalWrapperDesc) -> cave @ \(cave.hex)",
                "copyEnt @ \(helpers.copyEntitlementOffset.hex), isBoolTrue @ \(helpers.isOSBooleanTrueOffset.hex), release @ \(helpers.releaseOSObjectOffset.hex)",
            ]
        ))
        return records
    }

    // MARK: - Site discovery

    private struct PrivGrantSite {
        let mpoPrivGrantEntry: UInt64
        let callSiteOffset: UInt64
        let currentCallWord: UInt32
        let stockCallTarget: UInt64?
        let existingCave: UInt64?
        let sandboxExecRange: Range<UInt64>
        let mpcOpsHooks: [UInt64]
    }

    private func locatePrivGrantSite(
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> PrivGrantSite {
        let hooks = try sandboxHookTargets(in: image, layout: layout)
        let sandboxExecRange = try filesetExecutableRange(
            named: "com.apple.security.sandbox",
            in: image,
            layout: layout
        ) ?? executableRange(containing: hooks[0], in: layout)
        guard let sandboxExecRange else {
            throw PatchfinderError.invalidFixture("Sandbox hooks outside executable segment")
        }

        var matches: [PrivGrantSite] = []
        for hook in Set(hooks).sorted() {
            guard sandboxExecRange.contains(hook) else { continue }
            let prologue = ARM64.stubStart(atEntry: hook, in: image)
            let scanEnd = min(sandboxExecRange.upperBound, prologue + 128 * 4)
            var cursor = prologue
            while cursor + 24 <= scanEnd {
                if cursor > prologue, try image.readUInt32(at: cursor) == ARM64.pacibsp {
                    break
                }
                let w0 = try image.readUInt32(at: cursor)
                let w1 = try image.readUInt32(at: cursor + 4)
                let w2 = try image.readUInt32(at: cursor + 8)
                let w3 = try image.readUInt32(at: cursor + 12)
                let w4 = try image.readUInt32(at: cursor + 16)
                let w5 = try image.readUInt32(at: cursor + 20)
                if w0 == Self.strW1SpF0,
                   w1 == Self.movX2Sp,
                   w2 == Self.movW1OpB3,
                   w4 == Self.tstX0Bit33,
                   w5 == Self.csetW0Eq,
                   let callTarget = Self.decodeBranchLinkTarget(word: w3, at: cursor + 12, layout: layout)
                {
                    let callSite = cursor + 12
                    if try isPrivGrantShimPrologue(at: callTarget, in: image) {
                        matches.append(PrivGrantSite(
                            mpoPrivGrantEntry: hook,
                            callSiteOffset: callSite,
                            currentCallWord: w3,
                            stockCallTarget: nil,
                            existingCave: callTarget,
                            sandboxExecRange: sandboxExecRange,
                            mpcOpsHooks: hooks
                        ))
                    } else if sandboxExecRange.contains(callTarget) {
                        matches.append(PrivGrantSite(
                            mpoPrivGrantEntry: hook,
                            callSiteOffset: callSite,
                            currentCallWord: w3,
                            stockCallTarget: callTarget,
                            existingCave: nil,
                            sandboxExecRange: sandboxExecRange,
                            mpcOpsHooks: hooks
                        ))
                    }
                    break
                }
                cursor += 4
            }
        }

        guard let unique = matches.only else {
            if matches.isEmpty {
                throw PatchfinderError.missingAnchor("Sandbox mpo_priv_grant SB_GRANT check")
            }
            throw PatchfinderError.ambiguousCandidate(
                "Sandbox mpo_priv_grant",
                offsets: matches.map(\.mpoPrivGrantEntry)
            )
        }
        return unique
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
            guard let target = resolvePointer(raw, in: image, layout: layout),
                  target.isMultiple(of: 4),
                  executableRange(containing: target, in: layout) != nil
            else {
                break
            }
            // Existing compatibility patches (e.g. `kernel.sandbox.vnode-check-exec.target`)
            // can redirect an earlier `mpc_ops` slot to a `mov w0, #0; ret` leaf stub without
            // `pacibsp`/`bti c`; skip past those instead of truncating the hook table scan.
            guard try hasValidCodeEntry(at: target, in: image) else {
                continue
            }
            hooks.append(target)
        }

        guard !hooks.isEmpty else {
            throw PatchfinderError.noCandidate("Sandbox mpc_ops hooks")
        }
        return hooks
    }

    // MARK: - Helper discovery (`copyEntitlement`, `isOSBooleanTrue`, `releaseOSObject`)

    private struct SandboxHelpers {
        let copyEntitlementOffset: UInt64
        let isOSBooleanTrueOffset: UInt64
        let releaseOSObjectOffset: UInt64
    }

    private func locateSandboxHelpers(
        site: PrivGrantSite,
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> SandboxHelpers {
        let copyEnt = try locateCopyEntitlementHelper(
            in: site.sandboxExecRange,
            image: image,
            layout: layout
        )
        let release = try locateReleaseOSObjectHelper(
            copyEntitlement: copyEnt,
            in: site.sandboxExecRange,
            image: image,
            layout: layout
        )
        let isBoolTrue = try locateIsOSBooleanTrueHelper(
            in: site.sandboxExecRange,
            image: image,
            layout: layout
        )
        return SandboxHelpers(
            copyEntitlementOffset: copyEnt,
            isOSBooleanTrueOffset: isBoolTrue,
            releaseOSObjectOffset: release
        )
    }

    private func locateCopyEntitlementHelper(
        in sandboxExec: Range<UInt64>,
        image: BinaryImage,
        layout: MachOLayout
    ) throws -> UInt64 {
        let anchor = "AppleMobileFileIntegrity"
        let strings = image.findAll(utf8: anchor, nulTerminated: true)
        guard !strings.isEmpty else {
            throw PatchfinderError.missingAnchor(anchor)
        }

        let xrefs = try ARM64.adrpAddReferences(
            in: image,
            toTargets: strings.map { layout.virtualAddress(forFileOffset: $0) ?? $0 },
            scanRanges: [sandboxExec],
            addressForFileOffset: { layout.virtualAddress(forFileOffset: $0) ?? $0 }
        )
        guard let ref = xrefs.only else {
            if xrefs.isEmpty {
                throw PatchfinderError.missingAnchor("\(anchor) xref in Sandbox")
            }
            throw PatchfinderError.ambiguousCandidate(
                "\(anchor) xref in Sandbox",
                offsets: xrefs.map(\.adrpOffset)
            )
        }

        guard let amfiInit = ARM64.functionStart(
            beforeOrAt: ref.adrpOffset,
            in: image,
            layout: layout
        ) else {
            throw PatchfinderError.missingAnchor("Sandbox AMFI init function")
        }

        var callers: Set<UInt64> = []
        image.withRawBuffer { raw in
            let upper = min(sandboxExec.upperBound, UInt64(raw.count))
            guard upper >= 4 else { return }
            let last = Int(upper - 4)
            var cursor = Int((sandboxExec.lowerBound + 3) & ~UInt64(3))
            while cursor <= last {
                let w = UInt32(littleEndian: raw.loadUnaligned(fromByteOffset: cursor, as: UInt32.self))
                if w & 0xFC00_0000 == 0x9400_0000,
                   Self.decodeBranchLinkTarget(word: w, at: UInt64(cursor), layout: layout) == amfiInit,
                   let fn = ARM64.functionStart(beforeOrAt: UInt64(cursor), in: image, layout: layout)
                {
                    callers.insert(fn)
                }
                cursor += 4
            }
        }

        if let unique = callers.only {
            return unique
        }
        guard !callers.isEmpty else {
            throw PatchfinderError.missingAnchor("Sandbox copyEntitlement caller of AMFI init")
        }

        // Multiple Sandbox wrappers share `amfiInit` (e.g. copy/has/raw helpers).
        // Isolate `copyEntitlement(cred, entName)` uniquely as the wrapper called
        // immediately after loading `"com.apple.security.application-groups"`.
        let appGroupsAnchor = "com.apple.security.application-groups"
        let appGroupsStrings = image.findAll(utf8: appGroupsAnchor, nulTerminated: true)
        var narrowed: Set<UInt64> = []
        if !appGroupsStrings.isEmpty {
            let refs = try ARM64.adrpAddReferences(
                in: image,
                toTargets: appGroupsStrings.map { layout.virtualAddress(forFileOffset: $0) ?? $0 },
                scanRanges: [sandboxExec],
                addressForFileOffset: { layout.virtualAddress(forFileOffset: $0) ?? $0 }
            )
            for ref in refs {
                let lookEnd = min(sandboxExec.upperBound, ref.addOffset + 8 * 4)
                var scan = ref.addOffset + 4
                while scan + 4 <= lookEnd {
                    if let target = Self.decodeBranchLinkTarget(
                        word: try image.readUInt32(at: scan),
                        at: scan,
                        layout: layout
                    ), callers.contains(target) {
                        narrowed.insert(target)
                    }
                    scan += 4
                }
            }
        }
        guard let copyEnt = narrowed.only else {
            throw PatchfinderError.ambiguousCandidate(
                "Sandbox copyEntitlement",
                offsets: narrowed.isEmpty ? callers.sorted() : narrowed.sorted()
            )
        }
        return copyEnt
    }

    private func locateReleaseOSObjectHelper(
        copyEntitlement: UInt64,
        in sandboxExec: Range<UInt64>,
        image: BinaryImage,
        layout: MachOLayout
    ) throws -> UInt64 {
        var releaseCandidates: Set<UInt64> = []
        var cursor = (sandboxExec.lowerBound + 3) & ~UInt64(3)
        while cursor + 4 <= sandboxExec.upperBound {
            let w = try image.readUInt32(at: cursor)
            if Self.decodeBranchLinkTarget(word: w, at: cursor, layout: layout) == copyEntitlement {
                let lookEnd = min(sandboxExec.upperBound, cursor + 16 * 4)
                var scan = cursor + 4
                while scan + 4 <= lookEnd {
                    let sw = try image.readUInt32(at: scan)
                    if let target = Self.decodeBranchLinkTarget(word: sw, at: scan, layout: layout),
                       sandboxExec.contains(target),
                       try isOSObjectReleaseStub(at: target, in: image)
                    {
                        releaseCandidates.insert(target)
                    }
                    scan += 4
                }
            }
            cursor += 4
        }

        guard let release = releaseCandidates.only else {
            if releaseCandidates.isEmpty {
                throw PatchfinderError.missingAnchor("Sandbox OSObject::release stub")
            }
            throw PatchfinderError.ambiguousCandidate(
                "Sandbox OSObject::release stub",
                offsets: releaseCandidates.sorted()
            )
        }
        return release
    }

    /// Matches Sandbox's `OSObject::release` thunk:
    ///   bti c
    ///   cbz  x0, <ret>
    ///   ldr  x16, [x0]
    ///   mov  x17, x0
    ///   movk x17, #0xcda1, lsl #48
    ///   autda x16, x17
    ///   ldr  x8, [x16, #0x28]!
    ///   ...
    ///   braa x16, x17
    private func isOSObjectReleaseStub(at offset: UInt64, in image: BinaryImage) throws -> Bool {
        let start = (try? image.readUInt32(at: offset)) == ARM64.btiC ? offset + 4 : offset
        guard start + 11 * 4 <= UInt64(image.count) else { return false }
        let w0 = try image.readUInt32(at: start)
        let w1 = try image.readUInt32(at: start + 4)
        let w2 = try image.readUInt32(at: start + 8)
        let w3 = try image.readUInt32(at: start + 12)
        let w4 = try image.readUInt32(at: start + 16)
        let w5 = try image.readUInt32(at: start + 20)
        // cbz x0; ldr x16, [x0]; mov x17, x0; movk x17, #0xcda1, lsl #48; autda x16, x17; ldr x8, [x16, #0x28]!
        guard (w0 & 0xFF00_001F) == 0xB400_0000,
              w1 == 0xF940_0010,
              w2 == 0xAA00_03F1,
              w3 == 0xF2F9_B431,
              w4 == 0xDAC1_1A30,
              w5 == 0xF842_8E08
        else {
            return false
        }
        return true
    }

    private func locateIsOSBooleanTrueHelper(
        in sandboxExec: Range<UInt64>,
        image: BinaryImage,
        layout: MachOLayout
    ) throws -> UInt64 {
        let classStrings = image.findAll(utf8: "OSBoolean", nulTerminated: true)
        guard !classStrings.isEmpty else {
            throw PatchfinderError.missingAnchor("OSBoolean")
        }

        // Recover `OSBoolean::gMetaClass` from the static OSMetaClass constructor:
        //   adrp/add x0, &OSBoolean::gMetaClass
        //   adrp/add x1, "OSBoolean"
        //   ...
        //   mov w3, #0x10
        let kernelExecRanges = (try? normalKernelExecutableRanges(in: image, layout: layout))
            ?? layout.executableFileRanges
        var metaClassVAs: Set<UInt64> = []
        for sOff in classStrings {
            let sVA = layout.virtualAddress(forFileOffset: sOff) ?? sOff
            let refs = try ARM64.adrpAddReferences(
                in: image,
                to: sVA,
                scanRanges: kernelExecRanges,
                addressForFileOffset: { layout.virtualAddress(forFileOffset: $0) ?? $0 }
            )
            for ref in refs {
                guard ref.adrpOffset >= 8 else { continue }
                let prev0 = try image.readUInt32(at: ref.adrpOffset - 8)
                let prev1 = try image.readUInt32(at: ref.adrpOffset - 4)
                let adrpPC = layout.virtualAddress(forFileOffset: ref.adrpOffset - 8) ?? (ref.adrpOffset - 8)
                guard (prev0 & 0x9F00_001F) == 0x9000_0000, // adrp x0, ...
                      (prev1 & 0xFFC0_03FF) == 0x9100_0000  // add x0, x0, #imm12
                else {
                    continue
                }
                let metaVA = ARM64.adrpTarget(instruction: prev0, at: adrpPC) &+ ARM64.addImmediate(instruction: prev1)
                metaClassVAs.insert(metaVA)
            }
        }

        guard let osBoolMetaVA = metaClassVAs.only else {
            if metaClassVAs.isEmpty {
                throw PatchfinderError.missingAnchor("OSBoolean::gMetaClass constructor")
            }
            throw PatchfinderError.ambiguousAnchor("OSBoolean::gMetaClass", count: metaClassVAs.count)
        }
        let osBoolMetaFileOffset = layout.fileOffset(forVirtualAddress: osBoolMetaVA) ?? osBoolMetaVA

        // Match `Sandbox`'s `isOSBooleanTrue(obj, outIsBool)`:
        //   adrp x8, gotPage; ldr x8, [x8, #slot]; ldr x1, [x8]; bl safeMetaCast
        //   cbz x19, ...; cmp x0, #0; cset w8, ne; strb w8, [x19]; cbz x0, ...
        //   ldr x16, [x0]; mov x17, x0; movk x17, #0xcda1, lsl #48; autda x16, x17
        //   ldr x8, [x16, #0x88]!  (OSBoolean::isTrue vtable slot)
        var helperCandidates: Set<UInt64> = []
        var cursor = (sandboxExec.lowerBound + 3) & ~UInt64(3)
        while cursor + 16 * 4 <= sandboxExec.upperBound {
            let w0 = try image.readUInt32(at: cursor)
            let w1 = try image.readUInt32(at: cursor + 4)
            let w2 = try image.readUInt32(at: cursor + 8)
            let w3 = try image.readUInt32(at: cursor + 12)
            // adrp x8, ...; ldr x8, [x8, #imm]; ldr x1, [x8]; bl ...
            if (w0 & 0x9F00_001F) == 0x9000_0008,
               (w1 & 0xFFC0_03FF) == 0xF940_0108,
               w2 == 0xF940_0101,
               Self.decodeBranchLinkTarget(word: w3, at: cursor + 12, layout: layout) != nil
            {
                let adrpVA = layout.virtualAddress(forFileOffset: cursor) ?? cursor
                let gotVA = ARM64.adrpTarget(instruction: w0, at: adrpVA) &+ UInt64(((w1 >> 10) & 0xFFF) * 8)
                if let gotFileOff = layout.fileOffset(forVirtualAddress: gotVA),
                   gotFileOff + 8 <= UInt64(image.count),
                   let targetOff = resolvePointer(try image.readUInt64(at: gotFileOff), in: image, layout: layout),
                   targetOff + 8 <= UInt64(image.count),
                   let pointedOff = resolvePointer(try image.readUInt64(at: targetOff), in: image, layout: layout),
                   pointedOff == osBoolMetaFileOffset
                {
                    let w4 = try image.readUInt32(at: cursor + 16)
                    let w5 = try image.readUInt32(at: cursor + 20)
                    let w6 = try image.readUInt32(at: cursor + 24)
                    let w7 = try image.readUInt32(at: cursor + 28)
                    let w13 = try image.readUInt32(at: cursor + 52)
                    // cbz x19, +0x10; cmp x0, #0; cset w8, ne; strb w8, [x19]; ... ldr x8, [x16, #0x88]!
                    if w4 == 0xB400_0093,
                       w5 == 0xF100_001F,
                       w6 == 0x1A9F_07E8,
                       w7 == 0x3900_0268,
                       w13 == 0xF848_8E08,
                       let fn = ARM64.functionStart(beforeOrAt: cursor, in: image, layout: layout)
                    {
                        helperCandidates.insert(fn)
                    }
                }
            }
            cursor += 4
        }

        guard let helper = helperCandidates.only else {
            if helperCandidates.isEmpty {
                throw PatchfinderError.missingAnchor("Sandbox isOSBooleanTrue helper")
            }
            throw PatchfinderError.ambiguousCandidate(
                "Sandbox isOSBooleanTrue helper",
                offsets: helperCandidates.sorted()
            )
        }
        return helper
    }

    // MARK: - Compiled `system-privilege` decision tree extraction

    private struct PrivEntry: Equatable {
        let privID: UInt32
        let cstrOffset: UInt64
        let entitlement: String
    }

    private func extractPrivilegeTable(
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> [PrivEntry] {
        let dataRanges = layout.segments.filter { !$0.isExecutable }.map(\.fileRange)
        let scanRanges = dataRanges.isEmpty ? [UInt64(0)..<UInt64(image.count)] : dataRanges

        // Locate contiguous runs of 8-byte SBPL nodes `(type=0, filter=0x2a, privID:u16, match:u16, unmatch:u16)`.
        struct Chain {
            let startOffset: UInt64
            let nodeCount: Int
        }
        var chains: [Chain] = []
        for range in scanRanges {
            var cursor = (range.lowerBound + 7) & ~UInt64(7)
            let limit = min(range.upperBound, UInt64(image.count))
            while cursor + 8 <= limit {
                if image.data[Int(cursor)] == 0 && image.data[Int(cursor) + 1] == 0x2A {
                    let runStart = cursor
                    var count = 0
                    var ids: Set<UInt16> = []
                    while cursor + 8 <= limit,
                          image.data[Int(cursor)] == 0,
                          image.data[Int(cursor) + 1] == 0x2A
                    {
                        let pid = try Self.readUInt16(in: image, at: cursor + 2)
                        ids.insert(pid)
                        count += 1
                        cursor += 8
                    }
                    if Self.anchorPrivIDs.isSubset(of: ids) {
                        chains.append(Chain(startOffset: runStart, nodeCount: count))
                    }
                } else {
                    cursor += 8
                }
            }
        }

        guard let chain = chains.only else {
            if chains.isEmpty {
                throw PatchfinderError.missingAnchor("Sandbox system-privilege filter 0x2a chain")
            }
            throw PatchfinderError.ambiguousCandidate(
                "Sandbox system-privilege filter 0x2a chain",
                offsets: chains.map(\.startOffset)
            )
        }

        // The first match target immediately follows the last `0x2a` node (`priv=1000` -> `node[lastIdx + 1]`).
        let lastNodeOff = chain.startOffset + UInt64((chain.nodeCount - 1) * 8)
        let lastMatchIdx = UInt64(try Self.readUInt16(in: image, at: lastNodeOff + 4))
        let lastUnmatchIdx = UInt64(try Self.readUInt16(in: image, at: lastNodeOff + 6))
        let firstMatchNodeOff = lastNodeOff + 8
        guard firstMatchNodeOff >= lastMatchIdx * 8 else {
            throw PatchfinderError.invalidFixture("Sandbox node table base underflow")
        }
        let nodeBase = firstMatchNodeOff - lastMatchIdx * 8

        // Validate terminal DENY (`01 00 00 00 00 00 00 00`) at `lastUnmatchIdx`.
        let denyOff = nodeBase + lastUnmatchIdx * 8
        guard denyOff + 8 <= UInt64(image.count),
              try image.readUInt64(at: denyOff) == 0x0000_0000_0000_0001
        else {
            throw PatchfinderError.invalidFixture("Sandbox system-privilege DENY terminal mismatch")
        }

        // Validate sequential `unmatch` linkage across the `0x2a` chain and resolve each `0x57` node.
        var rawPairs: [(privID: UInt16, strArg: UInt16)] = []
        var grantTerminalIdx: UInt16?
        var seenPrivs: Set<UInt16> = []

        for i in 0..<chain.nodeCount {
            let off = chain.startOffset + UInt64(i * 8)
            let privID = try Self.readUInt16(in: image, at: off + 2)
            let matchIdx = try Self.readUInt16(in: image, at: off + 4)
            let unmatchIdx = try Self.readUInt16(in: image, at: off + 6)
            guard seenPrivs.insert(privID).inserted else {
                throw PatchfinderError.ambiguousAnchor("duplicate privID \(privID)", count: 2)
            }
            if i + 1 < chain.nodeCount {
                let expectedNextOff = nodeBase + UInt64(unmatchIdx) * 8
                guard expectedNextOff == off + 8 else {
                    throw PatchfinderError.invalidFixture("Sandbox priv chain linkage broken at \(privID)")
                }
            }

            let (strArg, gIdx) = try resolveEntitlementNode(
                at: matchIdx,
                nodeBase: nodeBase,
                in: image
            )
            if let existingGrant = grantTerminalIdx {
                guard existingGrant == gIdx else {
                    throw PatchfinderError.invalidFixture("Sandbox priv chain has multiple GRANT terminals")
                }
            } else {
                let gOff = nodeBase + UInt64(gIdx) * 8
                guard gOff + 8 <= UInt64(image.count),
                      try image.readUInt64(at: gOff) == 0x0000_0000_0000_0201 // t=1, action=2 (GRANT)
                else {
                    throw PatchfinderError.invalidFixture("Sandbox GRANT terminal invalid")
                }
                grantTerminalIdx = gIdx
            }
            rawPairs.append((privID, strArg))
        }

        // Uniquely solve `strBase` using `"com.apple.adjtime"` anchored on `privID == 1000`.
        guard let adjtimePair = rawPairs.first(where: { $0.privID == 1000 }) else {
            throw PatchfinderError.missingAnchor("privID 1000 (PRIV_ADJTIME)")
        }
        let adjtimeNeedle = Data([0x12, 0x00]) + Data("com.apple.adjtime\0".utf8)
        let adjtimeHits = image.findAll(adjtimeNeedle)
        guard let adjtimeRecordOff = adjtimeHits.only,
              adjtimeRecordOff >= UInt64(adjtimePair.strArg) * 8
        else {
            if adjtimeHits.isEmpty {
                throw PatchfinderError.missingAnchor("Sandbox length-prefixed com.apple.adjtime")
            }
            throw PatchfinderError.ambiguousAnchor("Sandbox com.apple.adjtime", count: adjtimeHits.count)
        }
        let strBase = adjtimeRecordOff - UInt64(adjtimePair.strArg) * 8

        var entries: [PrivEntry] = []
        entries.reserveCapacity(rawPairs.count)
        for pair in rawPairs.sorted(by: { $0.privID < $1.privID }) {
            let recOff = strBase + UInt64(pair.strArg) * 8
            guard recOff + 4 <= UInt64(image.count) else {
                throw PatchfinderError.invalidFixture("Sandbox entitlement record out of bounds for priv \(pair.privID)")
            }
            let len = Int(try Self.readUInt16(in: image, at: recOff))
            guard len >= 4, len <= 128, recOff + 2 + UInt64(len) <= UInt64(image.count) else {
                throw PatchfinderError.invalidFixture("Sandbox entitlement length invalid for priv \(pair.privID)")
            }
            let bytes = try image.bytes(at: recOff + 2, count: len)
            guard bytes.last == 0,
                  let text = String(bytes: bytes.dropLast(), encoding: .ascii),
                  text.hasPrefix("com.apple.") || text == "vm-pressure-level"
            else {
                throw PatchfinderError.invalidFixture("Sandbox entitlement string invalid for priv \(pair.privID)")
            }
            entries.append(PrivEntry(
                privID: UInt32(pair.privID),
                cstrOffset: recOff + 2,
                entitlement: text
            ))
        }
        return entries
    }

    private func resolveEntitlementNode(
        at startIdx: UInt16,
        nodeBase: UInt64,
        in image: BinaryImage,
        depth: Int = 0
    ) throws -> (strArg: UInt16, grantTerminal: UInt16) {
        guard depth <= 4 else {
            throw PatchfinderError.invalidFixture("Sandbox privilege match chain too deep")
        }
        let off = nodeBase + UInt64(startIdx) * 8
        guard off + 8 <= UInt64(image.count) else {
            throw PatchfinderError.invalidFixture("Sandbox match node out of bounds")
        }
        let nodeType = image.data[Int(off)]
        let filter = image.data[Int(off) + 1]
        let arg = try Self.readUInt16(in: image, at: off + 2)
        let matchIdx = try Self.readUInt16(in: image, at: off + 4)
        let unmatchIdx = try Self.readUInt16(in: image, at: off + 6)
        guard nodeType == 0 else {
            throw PatchfinderError.invalidFixture("Sandbox privilege match node is terminal unexpectedly")
        }
        if filter == 0x57 {
            return (arg, matchIdx)
        }
        // `priv=1015` guards `override-cpumon` behind two `filter 0x2b` attribute checks.
        if filter == 0x2B {
            if let hit = try? resolveEntitlementNode(at: matchIdx, nodeBase: nodeBase, in: image, depth: depth + 1) {
                return hit
            }
            return try resolveEntitlementNode(at: unmatchIdx, nodeBase: nodeBase, in: image, depth: depth + 1)
        }
        throw PatchfinderError.invalidFixture("Unexpected Sandbox privilege match filter \(UInt64(filter).hex)")
    }

    // MARK: - Trampoline emission & cave selection

    /// Emits the 36-word ARM64 trampoline followed by `table.count + 1`
    /// 8-byte `(privID: UInt32, strRel: Int32)` entries ending with `{0, 0}`.
    ///
    /// ### Entry contract (called via `BL` from `mpo_priv_grant`)
    /// - `x0`: `kauth_cred_t` (guards `NULL` and `(kauth_cred_t)-1` just like `eval_wrapper`)
    /// - `w1`: `0xb3` (`system-privilege`, ignored)
    /// - `x2`: pointer to stack `eval_ctx` (`[x2, #0xf0]` holds `uint32_t priv_id`)
    /// - Returns `x0 = 0x200000000` (`SB_GRANT`) if granted, `x0 = 0` otherwise.
    private func buildShim(
        cave: UInt64,
        table: [PrivEntry],
        helpers: SandboxHelpers,
        layout: MachOLayout
    ) throws -> [UInt32] {
        var words: [UInt32] = []
        words.reserveCapacity(Self.codeWordCount + (table.count + 1) * 2)

        func bl(fromWord index: Int, to target: UInt64, name: String) throws -> UInt32 {
            try Self.encodeDirectBranch(
                from: cave + UInt64(index * 4),
                to: target,
                link: true,
                layout: layout,
                description: name
            )
        }

        words.append(ARM64.pacibsp)                   // 0:  pacibsp
        words.append(0xA9BD_57F6)                     // 1:  stp x22, x21, [sp, #-0x30]!
        words.append(0xA901_4FF4)                     // 2:  stp x20, x19, [sp, #0x10]
        words.append(0xA902_7BFD)                     // 3:  stp x29, x30, [sp, #0x20]
        words.append(0x9100_83FD)                     // 4:  add x29, sp, #0x20
        words.append(0x9100_0408)                     // 5:  add x8, x0, #0x1
        words.append(0xF100_091F)                     // 6:  cmp x8, #0x2
        words.append(0x5400_0303)                     // 7:  b.lo L_deny (word 31)
        words.append(0xAA00_03F3)                     // 8:  mov x19, x0
        words.append(0xB940_F054)                     // 9:  ldr w20, [x2, #0xf0]
        words.append(0x1000_0355)                     // 10: adr x21, L_table (word 36, +104 bytes)
        words.append(0x2940_26A8)                     // 11: L_loop: ldp w8, w9, [x21]
        words.append(0x3400_0268)                     // 12: cbz w8, L_deny (word 31)
        words.append(0x6B14_011F)                     // 13: cmp w8, w20
        words.append(0x5400_0080)                     // 14: b.eq L_found (word 18)
        words.append(0x5400_0208)                     // 15: b.hi L_deny (word 31; table sorted ascending)
        words.append(0x9100_22B5)                     // 16: add x21, x21, #0x8
        words.append(0x17FF_FFFA)                     // 17: b L_loop (word 11)
        words.append(0x8B29_C2A1)                     // 18: L_found: add x1, x21, w9, sxtw
        words.append(0xAA13_03E0)                     // 19: mov x0, x19
        words.append(try bl(fromWord: 20, to: helpers.copyEntitlementOffset, name: "copyEntitlement"))
        words.append(0xB400_0140)                     // 21: cbz x0, L_deny (word 31)
        words.append(0xAA00_03F5)                     // 22: mov x21, x0
        words.append(0xAA1F_03E1)                     // 23: mov x1, xzr
        words.append(try bl(fromWord: 24, to: helpers.isOSBooleanTrueOffset, name: "isOSBooleanTrue"))
        words.append(0x2A00_03F6)                     // 25: mov w22, w0
        words.append(0xAA15_03E0)                     // 26: mov x0, x21
        words.append(try bl(fromWord: 27, to: helpers.releaseOSObjectOffset, name: "releaseOSObject"))
        words.append(0x3400_0076)                     // 28: cbz w22, L_deny (word 31)
        words.append(Self.sbGrantBitmaskWord)         // 29: movz x0, #0x2, lsl #32 (SB_GRANT)
        words.append(0x1400_0002)                     // 30: b L_ret (word 32)
        words.append(0xAA1F_03E0)                     // 31: L_deny: mov x0, xzr
        words.append(0xA942_7BFD)                     // 32: L_ret: ldp x29, x30, [sp, #0x20]
        words.append(0xA941_4FF4)                     // 33: ldp x20, x19, [sp, #0x10]
        words.append(0xA8C3_57F6)                     // 34: ldp x22, x21, [sp], #0x30
        words.append(0xD65F_0FFF)                     // 35: retab

        precondition(words.count == Self.codeWordCount)

        for (index, entry) in table.enumerated() {
            let entryOff = cave + UInt64((Self.codeWordCount + index * 2) * 4)
            let entryVA = layout.virtualAddress(forFileOffset: entryOff) ?? entryOff
            let strVA = layout.virtualAddress(forFileOffset: entry.cstrOffset) ?? entry.cstrOffset
            let delta = Int64(bitPattern: strVA) - Int64(bitPattern: entryVA)
            guard let rel32 = Int32(exactly: delta) else {
                throw PatchfinderError.invalidFixture(
                    "priv-grant entitlement string out of Int32 range for priv \(entry.privID)"
                )
            }
            words.append(entry.privID)
            words.append(UInt32(bitPattern: rel32))
        }
        // Sentinel `{0, 0}` terminating loop at word 12.
        words.append(0)
        words.append(0)
        return words
    }

    private func resolvePaddingCave(
        callSiteOffset: UInt64,
        table: [PrivEntry],
        helpers: SandboxHelpers,
        shimWordCount: UInt64,
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> UInt64 {
        let searchRanges = (try? normalKernelExecutableRanges(in: image, layout: layout))
            ?? layout.executableFileRanges
        let minimumWords = Self.headSlackWords + shimWordCount + Self.tailReserveWords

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
            if (try? buildShim(cave: cave, table: table, helpers: helpers, layout: layout)) != nil,
               (try? Self.encodeDirectBranch(
                   from: callSiteOffset,
                   to: cave,
                   link: true,
                   layout: layout,
                   description: "hook reachability"
               )) != nil
            {
                return cave
            }
        }
        throw PatchfinderError.noCandidate("reachable padding cave for hybrid mpo_priv_grant shim")
    }

    private func recoverEvalWrapper(
        in sandboxExec: Range<UInt64>,
        excluding excludeFn: UInt64,
        image: BinaryImage,
        layout: MachOLayout
    ) throws -> UInt64 {
        var counts: [UInt64: Int] = [:]
        var cursor = (sandboxExec.lowerBound + 3) & ~UInt64(3)
        while cursor + 8 <= sandboxExec.upperBound {
            let w0 = try image.readUInt32(at: cursor)
            let w1 = try image.readUInt32(at: cursor + 4)
            // mov w1, #op; bl eval_wrapper
            if (w0 & 0xFFE0_001F) == 0x5280_0001,
               let target = Self.decodeBranchLinkTarget(word: w1, at: cursor + 4, layout: layout),
               sandboxExec.contains(target)
            {
                if let fn = ARM64.functionStart(beforeOrAt: cursor, in: image, layout: layout), fn != excludeFn {
                    counts[target, default: 0] += 1
                }
            }
            cursor += 4
        }
        guard let maxCount = counts.values.max(), maxCount > 0 else {
            throw PatchfinderError.missingAnchor("Sandbox eval_wrapper recovery")
        }
        let winners = counts.filter { $0.value == maxCount }.map(\.key)
        guard let evalWrapper = winners.only else {
            throw PatchfinderError.ambiguousCandidate("Sandbox eval_wrapper", offsets: winners.sorted())
        }
        return evalWrapper
    }

    // MARK: - Mach-O & decoding helpers

    private func filesetExecutableRange(
        named targetName: String,
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> Range<UInt64>? {
        let commandCount = try image.readUInt32(at: 16)
        var commandOffset: UInt64 = 32
        var filesetEntryOffset: UInt64?

        for _ in 0..<commandCount {
            guard commandOffset + 8 <= UInt64(image.count) else { break }
            let cmd = try image.readUInt32(at: commandOffset)
            let cmdSize = UInt64(try image.readUInt32(at: commandOffset + 4))
            guard cmdSize >= 8 else { break }
            if cmd == 0x8000_0035, commandOffset + 28 <= UInt64(image.count) { // LC_FILESET_ENTRY
                let fileOffset = try image.readUInt64(at: commandOffset + 16)
                let nameOffset = UInt64(try image.readUInt32(at: commandOffset + 24))
                if nameOffset < cmdSize {
                    let nameStart = Int(commandOffset + nameOffset)
                    let nameEnd = Int(min(commandOffset + cmdSize, UInt64(image.count)))
                    if let nul = image.data[nameStart..<nameEnd].firstIndex(of: 0),
                       String(bytes: image.data[nameStart..<nul], encoding: .utf8) == targetName
                    {
                        filesetEntryOffset = fileOffset
                        break
                    }
                }
            }
            commandOffset += cmdSize
        }

        guard let entryOff = filesetEntryOffset else {
            return nil
        }

        let kCmdCount = try image.readUInt32(at: entryOff + 16)
        var kCmdOff = entryOff + 32
        for _ in 0..<kCmdCount {
            let cmd = try image.readUInt32(at: kCmdOff)
            let cmdSize = UInt64(try image.readUInt32(at: kCmdOff + 4))
            guard cmdSize >= 8 else { break }
            if cmd == 0x19 { // LC_SEGMENT_64
                let segNameBytes = try image.bytes(at: kCmdOff + 8, count: 16)
                let segName = String(bytes: segNameBytes.prefix { $0 != 0 }, encoding: .utf8)
                let fileOffset = try image.readUInt64(at: kCmdOff + 40)
                let fileSize = try image.readUInt64(at: kCmdOff + 48)
                if segName == "__TEXT_EXEC", fileSize > 0 {
                    return fileOffset..<(fileOffset + fileSize)
                }
            }
            kCmdOff += cmdSize
        }
        return nil
    }

    private func normalKernelExecutableRanges(
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> [Range<UInt64>] {
        if let range = try filesetExecutableRange(named: "com.apple.kernel", in: image, layout: layout) {
            return [range]
        }
        return layout.executableFileRanges
    }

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

    private func isPrivGrantShimPrologue(at offset: UInt64, in image: BinaryImage) throws -> Bool {
        guard offset + 8 * 4 <= UInt64(image.count) else { return false }
        let expected: [UInt32] = [
            ARM64.pacibsp,
            0xA9BD_57F6, // stp x22, x21, [sp, #-0x30]!
            0xA901_4FF4, // stp x20, x19, [sp, #0x10]
            0xA902_7BFD, // stp x29, x30, [sp, #0x20]
            0x9100_83FD, // add x29, sp, #0x20
            0x9100_0408, // add x8, x0, #0x1
            0xF100_091F, // cmp x8, #0x2
            0x5400_0303, // b.lo L_deny
        ]
        for (i, word) in expected.enumerated() {
            if (try image.readUInt32(at: offset + UInt64(i * 4))) != word {
                return false
            }
        }
        return true
    }

    private func hasValidCodeEntry(at entry: UInt64, in image: BinaryImage) throws -> Bool {
        guard entry + 4 <= UInt64(image.count) else { return false }
        let first = try image.readUInt32(at: entry)
        return first == ARM64.pacibsp || first == ARM64.btiC
    }

    private static func readUInt16(in image: BinaryImage, at offset: UInt64) throws -> UInt16 {
        let bytes = try image.bytes(at: offset, count: 2)
        return UInt16(bytes[bytes.startIndex]) | (UInt16(bytes[bytes.startIndex + 1]) << 8)
    }

    private static func decodeBranchLinkTarget(
        word: UInt32,
        at fileOffset: UInt64,
        layout: MachOLayout
    ) -> UInt64? {
        let va = layout.virtualAddress(forFileOffset: fileOffset) ?? fileOffset
        guard let targetVA = ARM64.branchLinkTarget(instruction: word, at: va) else { return nil }
        return layout.fileOffset(forVirtualAddress: targetVA) ?? targetVA
    }

    private static func encodeDirectBranch(
        from fileOffset: UInt64,
        to targetFileOffset: UInt64,
        link: Bool,
        layout: MachOLayout,
        description: String
    ) throws -> UInt32 {
        let fromVA = layout.virtualAddress(forFileOffset: fileOffset) ?? fileOffset
        let toVA = layout.virtualAddress(forFileOffset: targetFileOffset) ?? targetFileOffset
        guard let word = ARM64.encodeDirectBranch(
            link: link,
            instructionOffset: fromVA,
            target: toVA
        ) else {
            throw PatchfinderError.invalidFixture("branch out of range: \(description)")
        }
        return word
    }
}

