import Foundation

/// Backports iOS 27 (`24B156`) `EVFILT_WORKLOOP` flag bit 9 (`0x200`) semantics
/// onto `22H390` XNU so `24B156` `libdispatch.dylib` `0x388` workloop wake/discover
/// calls do not mutate existing waiter knotes or fire spurious wakeups.
///
/// ## Observed `22H390` vs `24B156` Binary Evidence
/// - Across all `2026-12-19` hybrid boots on `iPhone11,6` (`d331pap`), `locationd`
///   crashed **25 times** (including `locationd-2026-12-19-133922.ips` on the
///   744-record boot) on `Cohort:0` inside `_dispatch_lane_serial_drain+212`
///   (`PAC DA` failure on `dc->do_vtable`), `_dispatch_set_priority_and_voucher_slow+252`
///   (`SIGBUS` retaining RO `CFString @"com.apple.locationd"`), or jumping to
///   `0xffffff8000000000`, always with `x25` pointing to a reused stack address
///   (`stack_top - 0x2020` on 22/25 crashes across `CLMotionStateSilo`,
///   `IDSInternalQueue`, `CLStepCountNotifierSilo`, and
///   `com.apple.cloudkit.notification-listener`; `stack_top - 0x2a20` on 3/25
///   `CLClientManagerSilo` crashes).
/// - Diffing `24B156` `libdispatch.dylib` against iOS 18.1 `libdispatch.dylib`
///   reveals a new path in `__dispatch_lane_push_waiter` (`0x1af3d7e90..0x1af3d7ea8`)
///   and `__dispatch_event_loop_wait_for_ownership` (`0x1af3f0110..0x1af3f015c`)
///   that sends `EVFILT_WORKLOOP` with `fflags = 0x388` (`0x200 | NOTE_WL_IGNORE_ESTALE
///   | NOTE_WL_DISCOVER_OWNER | NOTE_WL_SYNC_WAKE`) and `ext[1] = 0x30_fffffffe`.
/// - Diffing all 7 `sysfilt_ops[16]` (`EVFILT_WORKLOOP`) callbacks between
///   `22H390` (`kc22`) and `24B156` (`kc24`) shows bit 9 (`0x200`) is the sole new
///   `NOTE_WL_*` flag:
///   1. `filt_wl_validate` (`kc24` `0xfffffff00a6ddaf4`): rejects `(fflags & 0x200)`
///      with `EV_DELETE` (`EINVAL = 22`).
///   2. `filt_wlattach` (`kc24` `0xfffffff00a6dfb18`, `0xfffffff00a6dfba8`,
///      `0xfffffff00a6dfbd8..0xfffffff00a6dfc00`): rejects `0x200` on
///      `THREAD_REQUEST` (`1`), adds `0x200` to the rejected `SYNC_WAIT` mask
///      (`0x90 -> 0x290`), rejects `(fflags & 0x280) == 0x200`, and rejects
///      `(fflags & 0x200) && kn_qos != 0` (`EINVAL = 22`).
///   3. `filt_wlupdate` (`kc24` `0xfffffff00a6dde10..0xfffffff00a6dde24`,
///      `0xfffffff00a6ddfb4`): when `is_touch == 1 && (kev->fflags & 0x200)`,
///      returns `-2` immediately without mutating the knote or triggering
///      `sync_wake`; clears `0x3f0` (`0xfffffc0f`) instead of `0x1f0`
///      (`0xfffffe0f`) when updating `kn->kn_sfflags`.
///   4. `filt_wltouch` (`kc24` `0xfffffff00a6df870..0xfffffff00a6df8a0`): returns
///      `0` immediately when `filt_wlupdate` returns `-2`, leaving
///      `kn->kn_sfflags`, `kn->kn_sdata`, and `kn->kn_ext` untouched.
/// - On unpatched `22H390`, `filt_wlupdate` ignores bit 9, overwrites the
///   existing waiter knote with `0x388` (leaving bit 9 stuck in `kn_sfflags`),
///   replaces owner state, and fires `sync_wake`.
///
/// ## Semantic Resolution Strategy (Zero Hardcoded Offsets)
/// 1. Locate `kevent_register` uniquely via `ldrh w8, [x1, #8]; mov w9, #0xffee/#0xffed;
///    cmp w8, w9; b.lo ...` followed by `eor x8, x8, #0xffff; adrp/add sysfilt_ops;
///    ldr x8, [sysfilt_ops, x8, lsl #3]`.
/// 2. Read `sysfilt_ops[16]` (`EVFILT_WORKLOOP = -17`) and validate its `filterops`
///    fields (`f_flags == 0x10000`, non-null callbacks, `f_peek == 0`).
/// 3. From `f_touch` (`filt_wltouch`), recover `filt_wl_validate`, `filt_wlupdate`
///    (either direct `BL` when clean or cave tail-branch when already patched),
///    and the `filt_wltouch` epilogue (`mov x0, x20; ldp ...; add sp, #0x50; retab`).
/// 4. Inside `filt_wlupdate`, locate the unique `and w8, w8, #0xfffffe0f` (clean)
///    or `and w8, w8, #0xfffffc0f` (patched) `kn_sfflags` clear.
/// 5. Inside `f_attach` (`filt_wlattach`), locate the unique `SYNC_WAIT` mask
///    (`mov w10, #0x90/#0x290; mov w0, #0x16; tst w9, w10`), the `THREAD_REQUEST`
///    `ldr x9, [x19, #0x38]` entry, and the `SYNC_WAKE|DISCOVER_OWNER`
///    `tbnz w9, #5, <einval>` check, verifying both share the same `EINVAL` tail.
/// 6. Emit a 28-word shim into `com.apple.kernel` `__TEXT_EXEC` padding
///    (`headSlackWords = 1792`, `tailReserveWords = 1024`, strictly disjoint from
///    `Sysctl`@64, `IOMFB`@256, `HIDEvent`@512, `IOGPU`@1024, `PrivGrant`@1536,
///    and tail-allocated `exec-handle-sugid`) plus the 6 inline edits (34 records).
///    Enforce all-or-nothing clean vs already-patched state consistency.
public struct KernelHybridWorkloopFlagResolver: Sendable {
    public static let name = "kernel-hybrid-workloop-flag"

    /// Disjoint slot past `KernelHybridPrivGrantResolver` (`headSlack = 1536`,
    /// 122 words ending at `+1658`) and well ahead of tail `exec-handle-sugid`.
    private static let headSlackWords: UInt64 = 1792
    private static let tailReserveWords: UInt64 = 1024

    // Cave block sizes (total 28 words = 112 bytes).
    private static let validateCaveWords: UInt64 = 9
    private static let touchCaveWords: UInt64 = 5
    private static let attach1CaveWords: UInt64 = 4
    private static let attach48CaveWords: UInt64 = 10
    private static let shimWordCount: UInt64 =
        validateCaveWords + touchCaveWords + attach1CaveWords + attach48CaveWords

    // EVFILT_WORKLOOP = -17 -> (-17 ^ 0xffff) == 16.
    private static let evfiltWorkloopIndex: UInt64 = 16
    private static let expectedWorkloopFilterFlags: UInt32 = 0x0001_0000

    // Exact observed instruction words for `22H390` `EVFILT_WORKLOOP`.
    private static let ldrhW8X1_8: UInt32 = 0x7940_1028     // ldrh w8, [x1, #8]
    private static let movW9_0xFFEE: UInt32 = 0x529F_FDC9   // mov w9, #0xffee (-18)
    private static let movW9_0xFFED: UInt32 = 0x529F_FDA9   // mov w9, #0xffed (-19)
    private static let cmpW8W9: UInt32 = 0x6B09_011F        // cmp w8, w9
    private static let eorX8_0xFFFF: UInt32 = 0xD240_3D08   // eor x8, x8, #0xffff

    private static let movX8X0: UInt32 = 0xAA00_03E8        // mov x8, x0
    private static let ldrW10X1_0x18: UInt32 = 0xB940_182A  // ldr w10, [x1, #0x18]
    private static let ldrhW9X1_0xA: UInt32 = 0x7940_1429   // ldrh w9, [x1, #0xa]
    private static let movW0_EINVAL: UInt32 = 0x5280_02C0   // mov w0, #0x16
    private static let movW8_0x80000000: UInt32 = 0x52B0_0008 // mov w8, #-0x80000000
    private static let movW0_ERANGE: UInt32 = 0x5280_0440   // mov w0, #0x22

    private static let andW8_0xFFFFFE0F: UInt32 = 0x1217_6908 // clear bits 4..8 (kc22)
    private static let andW8_0xFFFFFC0F: UInt32 = 0x1216_6508 // clear bits 4..9 (kc24)

    private static let movW4_1: UInt32 = 0x5280_0024        // mov w4, #1
    private static let movX2X19: UInt32 = 0xAA13_03E2       // mov x2, x19
    private static let movX0X20: UInt32 = 0xAA14_03E0       // mov x0, x20
    private static let movW20_0: UInt32 = 0x5280_0014       // mov w20, #0
    private static let ldrW8X2_0x18: UInt32 = 0xB940_1848   // ldr w8, [x2, #0x18]
    private static let retab: UInt32 = 0xD65F_0FFF          // retab

    private static let cmpW22_1: UInt32 = 0x7100_06DF       // cmp w22, #1
    private static let ldrX9X19_0x38: UInt32 = 0xF940_1E69  // ldr x9, [x19, #0x38]
    private static let ldrX10X8_0xE8: UInt32 = 0xF940_750A  // ldr x10, [x8, #0xe8]
    private static let movW10_0x90: UInt32 = 0x5280_120A    // mov w10, #0x90 (kc22)
    private static let movW10_0x290: UInt32 = 0x5280_520A   // mov w10, #0x290 (kc24)
    private static let tstW9W10: UInt32 = 0x6A0A_013F       // tst w9, w10
    private static let cmpX10X11: UInt32 = 0xEB0B_015F      // cmp x10, x11
    private static let ldrhW9X19_0x42: UInt32 = 0x7940_8669 // ldrh w9, [x19, #0x42]
    private static let ldrW10X19_0x44: UInt32 = 0xB940_466A // ldr w10, [x19, #0x44]
    private static let movW10_0x280: UInt32 = 0x5280_500A   // mov w10, #0x280
    private static let andW10W9W10: UInt32 = 0x0A0A_012A    // and w10, w9, w10
    private static let cmpW10_0x200: UInt32 = 0x7108_015F   // cmp w10, #0x200
    private static let movW21_0: UInt32 = 0x5280_0015       // mov w21, #0

    private struct WorkloopFilterOps {
        let fAttach: UInt64
        let fTouch: UInt64
    }

    private struct Sites {
        let validateHook: UInt64
        let validateOrig: UInt32
        let validateCont: UInt64

        let wlupdateFunc: UInt64
        let wlupdateClear: UInt64

        let touchCall: UInt64
        let touchEpilogue: UInt64

        let attachSyncWaitMask: UInt64
        let attach1Hook: UInt64
        let attach1Cont: UInt64
        let attach48Hook: UInt64
        let attach48Orig: UInt32
        let attach48Cont: UInt64
        let attachEinval: UInt64

        let existingCave: UInt64?
    }

    public init() {}

    public func resolve(in image: BinaryImage) throws -> [PatchRecord] {
        let layout = try MachOLayout(image: image)
        guard !layout.executableFileRanges.isEmpty else {
            throw PatchfinderError.missingAnchor("executable text ranges")
        }

        let opsAddr = try locateSysfiltOps(in: image, layout: layout)
        let wlOps = try readWorkloopFilterOps(sysfiltOpsOffset: opsAddr, in: image, layout: layout)
        let sites = try discoverSites(wlOps: wlOps, in: image, layout: layout)

        let cave: UInt64
        if let existing = sites.existingCave {
            cave = existing
        } else {
            cave = try resolvePaddingCave(sites: sites, in: image, layout: layout)
        }

        let shim = try buildShim(cave: cave, sites: sites, layout: layout)
        guard UInt64(shim.count) == Self.shimWordCount else {
            throw PatchfinderError.noCandidate(
                "internal error: expected \(Self.shimWordCount) shim words, built \(shim.count)"
            )
        }

        let validateCave = cave
        let touchCave = validateCave + Self.validateCaveWords * 4
        let attach1Cave = touchCave + Self.touchCaveWords * 4
        let attach48Cave = attach1Cave + Self.attach1CaveWords * 4

        let validateHookRepl = try Self.encodeDirectBranch(
            from: sites.validateHook, to: validateCave, link: false, layout: layout,
            description: "filt_wl_validate hook"
        )
        let touchCallOrig = try Self.encodeDirectBranch(
            from: sites.touchCall, to: sites.wlupdateFunc, link: true, layout: layout,
            description: "filt_wltouch original bl filt_wlupdate"
        )
        let touchCallRepl = try Self.encodeDirectBranch(
            from: sites.touchCall, to: touchCave, link: true, layout: layout,
            description: "filt_wltouch bl touchCave"
        )
        let attach1HookRepl = try Self.encodeDirectBranch(
            from: sites.attach1Hook, to: attach1Cave, link: false, layout: layout,
            description: "filt_wlattach THREAD_REQUEST hook"
        )
        let attach48HookRepl = try Self.encodeDirectBranch(
            from: sites.attach48Hook, to: attach48Cave, link: false, layout: layout,
            description: "filt_wlattach SYNC_WAKE|DISCOVER_OWNER hook"
        )

        var records: [PatchRecord] = []
        records.reserveCapacity(Int(Self.shimWordCount) + 6)

        for (index, word) in shim.enumerated() {
            let off = cave + UInt64(index) * 4
            records.append(PatchRecord(
                id: "kernel.hybrid-workloop-flag.shim.\(index)",
                component: "kernelcache",
                offset: off,
                original: 0,
                replacement: word,
                summary: "EVFILT_WORKLOOP NOTE_WL bit-9 (0x200) compatibility shim word \(index)",
                evidence: [
                    "matches 24B156 kc24 filt_wl_validate/filt_wlattach/filt_wlupdate/filt_wltouch bit-9 (0x200) checks",
                    "prevents 24B156 libdispatch 0x388 touch from mutating active waiter knotes or firing sync_wake",
                ]
            ))
        }

        records.append(PatchRecord(
            id: "kernel.hybrid-workloop-flag.validate-hook",
            component: "kernelcache",
            offset: sites.validateHook,
            original: sites.validateOrig,
            replacement: validateHookRepl,
            summary: "Reject EVFILT_WORKLOOP fflags bit 9 (0x200) with EV_DELETE (EINVAL)",
            evidence: ["matches 24B156 kc24 filt_wl_validate 0xfffffff00a6ddaf4"]
        ))
        records.append(PatchRecord(
            id: "kernel.hybrid-workloop-flag.wlupdate-sfflags-mask",
            component: "kernelcache",
            offset: sites.wlupdateClear,
            original: Self.andW8_0xFFFFFE0F,
            replacement: Self.andW8_0xFFFFFC0F,
            summary: "Clear EVFILT_WORKLOOP sfflags bits 4..9 (0x3f0) instead of 4..8 (0x1f0)",
            evidence: ["matches 24B156 kc24 filt_wlupdate 0xfffffff00a6ddfb4"]
        ))
        records.append(PatchRecord(
            id: "kernel.hybrid-workloop-flag.touch-call",
            component: "kernelcache",
            offset: sites.touchCall,
            original: touchCallOrig,
            replacement: touchCallRepl,
            summary: "Return 0 from filt_wltouch without modifying knote when fflags bit 9 (0x200) is set",
            evidence: ["matches 24B156 kc24 filt_wlupdate -2 / filt_wltouch -2 -> 0"]
        ))
        records.append(PatchRecord(
            id: "kernel.hybrid-workloop-flag.attach-syncwait-mask",
            component: "kernelcache",
            offset: sites.attachSyncWaitMask,
            original: Self.movW10_0x90,
            replacement: Self.movW10_0x290,
            summary: "Reject fflags bit 9 (0x200) on EVFILT_WORKLOOP SYNC_WAIT attach",
            evidence: ["matches 24B156 kc24 filt_wlattach 0xfffffff00a6dfba8"]
        ))
        records.append(PatchRecord(
            id: "kernel.hybrid-workloop-flag.attach-thread-request-hook",
            component: "kernelcache",
            offset: sites.attach1Hook,
            original: Self.ldrX9X19_0x38,
            replacement: attach1HookRepl,
            summary: "Reject fflags bit 9 (0x200) on EVFILT_WORKLOOP THREAD_REQUEST attach",
            evidence: ["matches 24B156 kc24 filt_wlattach 0xfffffff00a6dfb18"]
        ))
        records.append(PatchRecord(
            id: "kernel.hybrid-workloop-flag.attach-discover-hook",
            component: "kernelcache",
            offset: sites.attach48Hook,
            original: sites.attach48Orig,
            replacement: attach48HookRepl,
            summary: "Require DISCOVER_OWNER (0x80) and qos == 0 when fflags bit 9 (0x200) is set on attach",
            evidence: ["matches 24B156 kc24 filt_wlattach 0xfffffff00a6dfbd8..0xfffffff00a6dfc00"]
        ))

        try validateStateConsistency(records: records, existingCave: sites.existingCave, in: image)
        return records
    }

    // MARK: - Anchor Discovery

    private func locateSysfiltOps(in image: BinaryImage, layout: MachOLayout) throws -> UInt64 {
        var candidates: [UInt64] = []

        for range in layout.executableFileRanges {
            guard range.upperBound >= range.lowerBound + 40 else { continue }
            var cursor = (range.lowerBound + 3) & ~UInt64(3)
            let last = range.upperBound - 40
            while cursor <= last {
                let w0 = try image.readUInt32(at: cursor)
                if w0 == Self.ldrhW8X1_8 {
                    let w1 = try image.readUInt32(at: cursor + 4)
                    let w2 = try image.readUInt32(at: cursor + 8)
                    let w3 = try image.readUInt32(at: cursor + 12)
                    if (w1 == Self.movW9_0xFFEE || w1 == Self.movW9_0xFFED),
                       w2 == Self.cmpW8W9,
                       Self.isCondBranch(w3, cond: 0x3) // b.lo
                    {
                        if let tableOffset = try matchSysfiltOpsLoad(after: cursor + 16, in: image, layout: layout) {
                            candidates.append(tableOffset)
                        }
                    }
                }
                cursor += 4
            }
        }

        let unique = Array(Set(candidates)).sorted()
        guard unique.count == 1 else {
            throw PatchfinderError.noCandidate(
                "expected unique sysfilt_ops anchor from kevent_register, found \(unique.count)"
            )
        }
        return unique[0]
    }

    private func matchSysfiltOpsLoad(
        after start: UInt64,
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> UInt64? {
        for i in 0..<10 {
            let off = start + UInt64(i) * 4
            guard off + 20 <= UInt64(image.count) else { break }
            if try image.readUInt32(at: off) == Self.eorX8_0xFFFF {
                let adrpOff = off + 4
                let addOff = off + 8
                let nextOff = off + 12
                let adrp = try image.readUInt32(at: adrpOff)
                let add = try image.readUInt32(at: addOff)
                let next = try image.readUInt32(at: nextOff)
                guard let adrpPage = Self.decodeADRP(adrp, at: adrpOff, layout: layout),
                      let (addDst, addSrc, addImm) = Self.decodeAddImm64(add),
                      let adrpRd = Self.adrpRd(adrp),
                      addDst == adrpRd, addSrc == adrpRd
                else {
                    continue
                }
                let matchedScaledLoad = Self.isLdrRegScaled8(next, base: addDst, index: 8, dst: 8)
                let afterNext = try image.readUInt32(at: nextOff + 4)
                let matchedAddThenLdr =
                    Self.isAddRegScaled3(next, base: addDst, index: 8, dst: 8)
                    && afterNext == 0xF940_0108 // ldr x8, [x8]
                guard matchedScaledLoad || matchedAddThenLdr else {
                    continue
                }
                let tableVA = adrpPage &+ UInt64(addImm)
                guard let tableFileOffset = layout.fileOffset(forVirtualAddress: tableVA) else {
                    continue
                }
                return tableFileOffset
            }
        }
        return nil
    }

    private func readWorkloopFilterOps(
        sysfiltOpsOffset: UInt64,
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> WorkloopFilterOps {
        let entryOffset = sysfiltOpsOffset + Self.evfiltWorkloopIndex * 8
        guard entryOffset + 8 <= UInt64(image.count) else {
            throw PatchfinderError.missingAnchor("sysfilt_ops[16] entry out of bounds")
        }
        let opsRaw = try image.readUInt64(at: entryOffset)
        guard let opsOffset = resolveKernelPointer(opsRaw, layout: layout),
              opsOffset + 72 <= UInt64(image.count)
        else {
            throw PatchfinderError.missingAnchor("EVFILT_WORKLOOP filterops pointer invalid")
        }

        let fFlags = try image.readUInt32(at: opsOffset)
        guard fFlags == Self.expectedWorkloopFilterFlags else {
            throw PatchfinderError.noCandidate(
                String(format: "unexpected EVFILT_WORKLOOP f_flags: 0x%x", fFlags)
            )
        }
        let fAttach = try resolveExecPointer(at: opsOffset + 8, in: image, layout: layout, name: "f_attach")
        let _ = try resolveExecPointer(at: opsOffset + 16, in: image, layout: layout, name: "f_detach")
        let _ = try resolveExecPointer(at: opsOffset + 24, in: image, layout: layout, name: "f_event")
        let fTouch = try resolveExecPointer(at: opsOffset + 32, in: image, layout: layout, name: "f_touch")
        let _ = try resolveExecPointer(at: opsOffset + 40, in: image, layout: layout, name: "f_allow_drop")
        let _ = try resolveExecPointer(at: opsOffset + 48, in: image, layout: layout, name: "f_process")
        let _ = try resolveExecPointer(at: opsOffset + 56, in: image, layout: layout, name: "f_post_register_wait")
        let fPeek = try image.readUInt64(at: opsOffset + 64)
        guard fPeek == 0 else {
            throw PatchfinderError.noCandidate("unexpected non-null EVFILT_WORKLOOP f_peek")
        }
        return WorkloopFilterOps(fAttach: fAttach, fTouch: fTouch)
    }

    private func discoverSites(
        wlOps: WorkloopFilterOps,
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> Sites {
        // --- 1. filt_wltouch ---
        let touchScanEnd = min(wlOps.fTouch + 0x240, UInt64(image.count))
        let validateFunc = try findFiltWlValidateCall(in: wlOps.fTouch..<touchScanEnd, image: image, layout: layout)
        let (touchCall, wlupdateFunc, existingCave) = try findTouchUpdateCall(
            in: wlOps.fTouch..<touchScanEnd,
            image: image,
            layout: layout
        )
        let touchEpilogue = try findTouchEpilogue(in: wlOps.fTouch..<touchScanEnd, image: image)

        // --- 2. filt_wl_validate ---
        let (validateHook, validateOrig, validateCont) = try findValidateHook(
            validateFunc: validateFunc,
            existingCave: existingCave,
            in: image,
            layout: layout
        )

        // --- 3. filt_wlupdate ---
        let wlupdateClear = try findWlupdateClearSite(wlupdateFunc: wlupdateFunc, in: image)

        // --- 4. filt_wlattach ---
        let attachScanEnd = min(wlOps.fAttach + 0x260, UInt64(image.count))
        let attachRange = wlOps.fAttach..<attachScanEnd
        let (attachSyncWaitMask, attach1Hook, attach1Cont, attach48Hook, attach48Orig, attach48Cont, attachEinval) =
            try findAttachSites(
                in: attachRange,
                existingCave: existingCave,
                image: image,
                layout: layout
            )

        return Sites(
            validateHook: validateHook,
            validateOrig: validateOrig,
            validateCont: validateCont,
            wlupdateFunc: wlupdateFunc,
            wlupdateClear: wlupdateClear,
            touchCall: touchCall,
            touchEpilogue: touchEpilogue,
            attachSyncWaitMask: attachSyncWaitMask,
            attach1Hook: attach1Hook,
            attach1Cont: attach1Cont,
            attach48Hook: attach48Hook,
            attach48Orig: attach48Orig,
            attach48Cont: attach48Cont,
            attachEinval: attachEinval,
            existingCave: existingCave
        )
    }

    private func findFiltWlValidateCall(
        in range: Range<UInt64>,
        image: BinaryImage,
        layout: MachOLayout
    ) throws -> UInt64 {
        var cursor = range.lowerBound
        while cursor + 4 <= range.upperBound {
            let w = try image.readUInt32(at: cursor)
            if let dst = Self.decodeDirectBranch(w, at: cursor, expectLink: true, layout: layout) {
                if try looksLikeFiltWlValidate(at: dst, in: image) {
                    return dst
                }
            }
            cursor += 4
        }
        throw PatchfinderError.missingAnchor("filt_wl_validate call inside filt_wltouch")
    }

    private func looksLikeFiltWlValidate(at offset: UInt64, in image: BinaryImage) throws -> Bool {
        guard offset + 0x100 <= UInt64(image.count) else { return false }
        guard try image.readUInt32(at: offset) == Self.movX8X0,
              try image.readUInt32(at: offset + 4) == Self.ldrW10X1_0x18
        else {
            return false
        }
        var sawEINVAL = false
        var sawERANGE = false
        var sawSyncWait = false
        for i in 2..<64 {
            let w = try image.readUInt32(at: offset + UInt64(i) * 4)
            if w == Self.movW0_EINVAL { sawEINVAL = true }
            if w == Self.movW0_ERANGE { sawERANGE = true }
            if w == Self.movW8_0x80000000 { sawSyncWait = true }
        }
        return sawEINVAL && sawERANGE && sawSyncWait
    }

    private func findValidateHook(
        validateFunc: UInt64,
        existingCave: UInt64?,
        in image: BinaryImage,
        layout: MachOLayout
    ) throws -> (hook: UInt64, orig: UInt32, cont: UInt64) {
        let hook = validateFunc + 8
        let w = try image.readUInt32(at: hook)
        // Clean: `tbz w10, #7, <cont>`
        if let cont = Self.decodeTBZ(w, at: hook, reg: 10, bit: 7, isNonZero: false) {
            guard try image.readUInt32(at: hook + 4) == Self.ldrhW9X1_0xA else {
                throw PatchfinderError.noCandidate("unexpected instruction after filt_wl_validate tbz")
            }
            return (hook, w, cont)
        }
        // Patched: `b <validateCave>`
        if let existingCave,
           let dst = Self.decodeDirectBranch(w, at: hook, expectLink: false, layout: layout),
           dst == existingCave,
           let cont = Self.decodeDirectBranch(
               try image.readUInt32(at: dst + 6 * 4),
               at: dst + 6 * 4,
               expectLink: false,
               layout: layout
           ),
           cont == hook + 12
        {
            let origTBZ = Self.encodeTBZ(reg: 10, bit: 7, isNonZero: false, from: hook, to: cont)!
            return (hook, origTBZ, cont)
        }
        throw PatchfinderError.noCandidate("unexpected instruction at filt_wl_validate+8")
    }

    private func findTouchUpdateCall(
        in range: Range<UInt64>,
        image: BinaryImage,
        layout: MachOLayout
    ) throws -> (callSite: UInt64, wlupdateFunc: UInt64, existingCave: UInt64?) {
        var matches: [(UInt64, UInt64, UInt64?)] = []
        var cursor = range.lowerBound
        while cursor + 12 <= range.upperBound {
            if try image.readUInt32(at: cursor) == Self.movX2X19,
               try image.readUInt32(at: cursor + 4) == Self.movW4_1
            {
                let callOff = cursor + 8
                let w = try image.readUInt32(at: callOff)
                if let target = Self.decodeDirectBranch(w, at: callOff, expectLink: true, layout: layout) {
                    if target + 20 <= UInt64(image.count),
                       try image.readUInt32(at: target) == Self.ldrW8X2_0x18,
                       try image.readUInt32(at: target + 4) == Self.encodeTBZ(reg: 8, bit: 9, isNonZero: false, from: target + 4, to: target + 16)!,
                       try image.readUInt32(at: target + 8) == Self.movW20_0,
                       let realTarget = Self.decodeDirectBranch(try image.readUInt32(at: target + 16), at: target + 16, expectLink: false, layout: layout),
                       target >= Self.validateCaveWords * 4
                    {
                        let caveBase = target - Self.validateCaveWords * 4
                        matches.append((callOff, realTarget, caveBase))
                    } else {
                        matches.append((callOff, target, nil))
                    }
                }
            }
            cursor += 4
        }
        guard matches.count == 1 else {
            throw PatchfinderError.noCandidate(
                "expected unique filt_wlupdate call in filt_wltouch, found \(matches.count)"
            )
        }
        return matches[0]
    }

    private func findTouchEpilogue(in range: Range<UInt64>, image: BinaryImage) throws -> UInt64 {
        var matches: [UInt64] = []
        var cursor = range.lowerBound
        while cursor + 28 <= range.upperBound {
            if try image.readUInt32(at: cursor) == Self.movX0X20,
               try image.readUInt32(at: cursor + 24) == Self.retab
            {
                matches.append(cursor)
            }
            cursor += 4
        }
        guard matches.count == 1 else {
            throw PatchfinderError.noCandidate(
                "expected unique filt_wltouch epilogue (mov x0, x20; ...; retab), found \(matches.count)"
            )
        }
        return matches[0]
    }

    private func findWlupdateClearSite(wlupdateFunc: UInt64, in image: BinaryImage) throws -> UInt64 {
        let scanEnd = min(wlupdateFunc + 0x680, UInt64(image.count))
        var matches: [UInt64] = []
        var cursor = wlupdateFunc
        while cursor + 4 <= scanEnd {
            let w = try image.readUInt32(at: cursor)
            if w == Self.andW8_0xFFFFFE0F || w == Self.andW8_0xFFFFFC0F {
                matches.append(cursor)
            }
            cursor += 4
        }
        guard matches.count == 1 else {
            throw PatchfinderError.noCandidate(
                "expected unique kn_sfflags clear mask in filt_wlupdate, found \(matches.count)"
            )
        }
        return matches[0]
    }

    private func findAttachSites(
        in range: Range<UInt64>,
        existingCave: UInt64?,
        image: BinaryImage,
        layout: MachOLayout
    ) throws -> (
        syncWaitMask: UInt64,
        attach1Hook: UInt64,
        attach1Cont: UInt64,
        attach48Hook: UInt64,
        attach48Orig: UInt32,
        attach48Cont: UInt64,
        attachEinval: UInt64
    ) {
        var syncWaitHits: [UInt64] = []
        var attach1Hits: [(UInt64, UInt64, UInt64)] = []
        var attach48Hits: [(UInt64, UInt32, UInt64, UInt64)] = []

        var cursor = range.lowerBound
        while cursor + 16 <= range.upperBound {
            let w0 = try image.readUInt32(at: cursor)
            let w1 = try image.readUInt32(at: cursor + 4)
            let w2 = try image.readUInt32(at: cursor + 8)

            // SYNC_WAIT mask: `mov w10, #0x90/#0x290; mov w0, #0x16; tst w9, w10`
            if (w0 == Self.movW10_0x90 || w0 == Self.movW10_0x290),
               w1 == Self.movW0_EINVAL,
               w2 == Self.tstW9W10
            {
                syncWaitHits.append(cursor)
            }

            // THREAD_REQUEST: `cmp w22, #1; b.ne <einval>; <ldr x9,[x19,#0x38] | b attach1Cave>; ldr x10,[x8,#0xe8]`
            if w0 == Self.cmpW22_1,
               let einvalTarget = Self.decodeCondBranch(w1, at: cursor + 4, cond: 0x1), // b.ne
               try image.readUInt32(at: cursor + 12) == Self.ldrX10X8_0xE8
            {
                let hookOff = cursor + 8
                let hw = w2
                if hw == Self.ldrX9X19_0x38 {
                    attach1Hits.append((hookOff, hookOff + 4, einvalTarget))
                } else if let existingCave,
                          let dst = Self.decodeDirectBranch(hw, at: hookOff, expectLink: false, layout: layout),
                          dst == existingCave + (Self.validateCaveWords + Self.touchCaveWords) * 4
                {
                    attach1Hits.append((hookOff, hookOff + 4, einvalTarget))
                }
            }

            // SYNC_WAKE|DISCOVER_OWNER: `cmp x10, x11; b.eq <einval>; <tbnz w9,#5,<einval> | b attach48Cave>; ldrh w9,[x19,#0x42]`
            if w0 == Self.cmpX10X11,
               let einvalTarget = Self.decodeCondBranch(w1, at: cursor + 4, cond: 0x0), // b.eq
               try image.readUInt32(at: cursor + 12) == Self.ldrhW9X19_0x42
            {
                let hookOff = cursor + 8
                let hw = w2
                if let tbnzDst = Self.decodeTBZ(hw, at: hookOff, reg: 9, bit: 5, isNonZero: true),
                   tbnzDst == einvalTarget
                {
                    attach48Hits.append((hookOff, hw, hookOff + 4, einvalTarget))
                } else if let existingCave,
                          let dst = Self.decodeDirectBranch(hw, at: hookOff, expectLink: false, layout: layout),
                          dst == existingCave + (Self.validateCaveWords + Self.touchCaveWords + Self.attach1CaveWords) * 4
                {
                    let origTBNZ = Self.encodeTBZ(reg: 9, bit: 5, isNonZero: true, from: hookOff, to: einvalTarget)!
                    attach48Hits.append((hookOff, origTBNZ, hookOff + 4, einvalTarget))
                }
            }

            cursor += 4
        }

        guard syncWaitHits.count == 1 else {
            throw PatchfinderError.noCandidate(
                "expected unique SYNC_WAIT mask check in filt_wlattach, found \(syncWaitHits.count)"
            )
        }
        guard attach1Hits.count == 1 else {
            throw PatchfinderError.noCandidate(
                "expected unique THREAD_REQUEST check in filt_wlattach, found \(attach1Hits.count)"
            )
        }
        guard attach48Hits.count == 1 else {
            throw PatchfinderError.noCandidate(
                "expected unique SYNC_WAKE|DISCOVER_OWNER check in filt_wlattach, found \(attach48Hits.count)"
            )
        }
        let a1 = attach1Hits[0]
        let a48 = attach48Hits[0]
        guard a1.2 == a48.3 else {
            throw PatchfinderError.noCandidate("filt_wlattach EINVAL return targets disagree")
        }
        guard try image.readUInt32(at: a1.2) == Self.movW21_0 else {
            throw PatchfinderError.noCandidate("unexpected instruction at filt_wlattach EINVAL target")
        }
        return (syncWaitHits[0], a1.0, a1.1, a48.0, a48.1, a48.2, a1.2)
    }

    // MARK: - Shim Assembly & Cave Selection

    private func buildShim(cave: UInt64, sites: Sites, layout: MachOLayout) throws -> [UInt32] {
        var words: [UInt32] = []
        words.reserveCapacity(Int(Self.shimWordCount))

        // Block 1: validateCave (9 words)
        // Matches 24B156 kc24 filt_wl_validate (0xfffffff00a6ddae8..0xfffffff00a6ddb00):
        // reject EV_DELETE when either bit 7 (DISCOVER_OWNER) or bit 9 (0x200) is set.
        let vBase = cave
        let vContB = try Self.encodeDirectBranch(
            from: vBase + 6 * 4, to: sites.validateCont, link: false, layout: layout,
            description: "validateCave resume"
        )
        words.append(Self.encodeTBZ(reg: 10, bit: 7, isNonZero: false, from: vBase + 0, to: vBase + 3 * 4)!)
        words.append(Self.ldrhW9X1_0xA)
        words.append(Self.encodeTBZ(reg: 9, bit: 1, isNonZero: true, from: vBase + 2 * 4, to: vBase + 7 * 4)!)
        words.append(Self.encodeTBZ(reg: 10, bit: 9, isNonZero: false, from: vBase + 3 * 4, to: vBase + 6 * 4)!)
        words.append(Self.ldrhW9X1_0xA)
        words.append(Self.encodeTBZ(reg: 9, bit: 1, isNonZero: true, from: vBase + 5 * 4, to: vBase + 7 * 4)!)
        words.append(vContB)
        words.append(Self.movW0_EINVAL)
        words.append(ARM64.ret)

        // Block 2: touchCave (5 words)
        // Called via BL from filt_wltouch (replacing BL filt_wlupdate).
        // If kev->fflags bit 9 (0x200) is set, return 0 via filt_wltouch's epilogue
        // without updating kn_sfflags/kn_sdata/kn_ext or triggering sync_wake.
        // Otherwise tail-branch to filt_wlupdate preserving x0..x4 and lr.
        let tBase = vBase + Self.validateCaveWords * 4
        let tEpilogueB = try Self.encodeDirectBranch(
            from: tBase + 3 * 4, to: sites.touchEpilogue, link: false, layout: layout,
            description: "touchCave filt_wltouch epilogue"
        )
        let tOrigB = try Self.encodeDirectBranch(
            from: tBase + 4 * 4, to: sites.wlupdateFunc, link: false, layout: layout,
            description: "touchCave tail-branch filt_wlupdate"
        )
        words.append(Self.ldrW8X2_0x18)
        words.append(Self.encodeTBZ(reg: 8, bit: 9, isNonZero: false, from: tBase + 1 * 4, to: tBase + 4 * 4)!)
        words.append(Self.movW20_0)
        words.append(tEpilogueB)
        words.append(tOrigB)

        // Block 3: attach1Cave (4 words)
        // Matches 24B156 kc24 filt_wlattach (0xfffffff00a6dfb18):
        // reject bit 9 (0x200) on THREAD_REQUEST attach (w0 already EINVAL).
        let a1Base = tBase + Self.touchCaveWords * 4
        let a1ContB = try Self.encodeDirectBranch(
            from: a1Base + 2 * 4, to: sites.attach1Cont, link: false, layout: layout,
            description: "attach1Cave resume"
        )
        let a1EinvalB = try Self.encodeDirectBranch(
            from: a1Base + 3 * 4, to: sites.attachEinval, link: false, layout: layout,
            description: "attach1Cave EINVAL"
        )
        words.append(Self.encodeTBZ(reg: 9, bit: 9, isNonZero: true, from: a1Base + 0, to: a1Base + 3 * 4)!)
        words.append(Self.ldrX9X19_0x38)
        words.append(a1ContB)
        words.append(a1EinvalB)

        // Block 4: attach48Cave (10 words)
        // Matches 24B156 kc24 filt_wlattach (0xfffffff00a6dfbd8..0xfffffff00a6dfc04):
        // reject (fflags & 0x280) == 0x200, preserve NOTE_WL_UPDATE_QOS (bit 5) rejection,
        // and reject (fflags & 0x200) && kn->kn_qos != 0 (w0 already EINVAL).
        let a48Base = a1Base + Self.attach1CaveWords * 4
        let a48ContB = try Self.encodeDirectBranch(
            from: a48Base + 8 * 4, to: sites.attach48Cont, link: false, layout: layout,
            description: "attach48Cave resume"
        )
        let a48EinvalB = try Self.encodeDirectBranch(
            from: a48Base + 9 * 4, to: sites.attachEinval, link: false, layout: layout,
            description: "attach48Cave EINVAL"
        )
        words.append(Self.movW10_0x280)
        words.append(Self.andW10W9W10)
        words.append(Self.cmpW10_0x200)
        words.append(Self.encodeCondBranch(cond: 0x0, from: a48Base + 3 * 4, to: a48Base + 9 * 4)!) // b.eq
        words.append(Self.encodeTBZ(reg: 9, bit: 5, isNonZero: true, from: a48Base + 4 * 4, to: a48Base + 9 * 4)!)
        words.append(Self.encodeTBZ(reg: 9, bit: 9, isNonZero: false, from: a48Base + 5 * 4, to: a48Base + 8 * 4)!)
        words.append(Self.ldrW10X19_0x44)
        words.append(Self.encodeCBZ(reg: 10, isNonZero: true, from: a48Base + 7 * 4, to: a48Base + 9 * 4)!) // cbnz
        words.append(a48ContB)
        words.append(a48EinvalB)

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
            let touchCave = cave + Self.validateCaveWords * 4
            let attach1Cave = touchCave + Self.touchCaveWords * 4
            let attach48Cave = attach1Cave + Self.attach1CaveWords * 4
            if (try? buildShim(cave: cave, sites: sites, layout: layout)) != nil,
               (try? Self.encodeDirectBranch(from: sites.validateHook, to: cave, link: false, layout: layout, description: "v")) != nil,
               (try? Self.encodeDirectBranch(from: sites.touchCall, to: touchCave, link: true, layout: layout, description: "t")) != nil,
               (try? Self.encodeDirectBranch(from: sites.attach1Hook, to: attach1Cave, link: false, layout: layout, description: "a1")) != nil,
               (try? Self.encodeDirectBranch(from: sites.attach48Hook, to: attach48Cave, link: false, layout: layout, description: "a48")) != nil
            {
                return cave
            }
        }
        throw PatchfinderError.noCandidate("reachable padding cave for hybrid EVFILT_WORKLOOP bit-9 shim")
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
                "mixed EVFILT_WORKLOOP bit-9 patch state (existingCave=\(existingCave.map { String(format: "0x%llx", $0) } ?? "nil"))"
            )
        }
    }

    // MARK: - Pointer & Branch Helpers

    private func resolveKernelPointer(_ raw: UInt64, layout: MachOLayout) -> UInt64? {
        guard raw != 0 else { return nil }
        if let direct = layout.fileOffset(forVirtualAddress: raw) {
            return direct
        }
        // Chained-fixup authenticated kernel pointer: baseVA + low 32-bit offset.
        if let textSeg = layout.segments.first(where: { $0.name == "__TEXT" }) {
            let va = textSeg.virtualAddress &+ (raw & 0xFFFF_FFFF)
            if let mapped = layout.fileOffset(forVirtualAddress: va) {
                return mapped
            }
        }
        return nil
    }

    private func resolveExecPointer(
        at offset: UInt64,
        in image: BinaryImage,
        layout: MachOLayout,
        name: String
    ) throws -> UInt64 {
        let raw = try image.readUInt64(at: offset)
        guard let target = resolveKernelPointer(raw, layout: layout),
              layout.executableFileRanges.contains(where: { $0.contains(target) })
        else {
            throw PatchfinderError.missingAnchor("EVFILT_WORKLOOP \(name) pointer invalid or non-executable")
        }
        return target
    }

    private func normalKernelExecutableRanges(in image: BinaryImage, layout: MachOLayout) throws -> [Range<UInt64>] {
        // On fileset kernelcaches, restrict cave search strictly to com.apple.kernel's
        // __TEXT_EXEC,__text section so the cave never lands in an unmapped/PPL/KLD hole
        // between fileset entries (e.g. past 0x1629bcc on 22H390).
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
            if cmd == 0x19, cmdSize >= 72 {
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

    private static func decodeADRP(_ word: UInt32, at offset: UInt64, layout: MachOLayout) -> UInt64? {
        guard (word & 0x9F00_0000) == 0x9000_0000,
              let va = layout.virtualAddress(forFileOffset: offset)
        else { return nil }
        let immlo = Int64((word >> 29) & 0x3)
        let immhi = Int64((word >> 5) & 0x7_FFFF)
        var imm21 = (immhi << 2) | immlo
        if (imm21 & (1 << 20)) != 0 {
            imm21 -= (1 << 21)
        }
        return UInt64(bitPattern: Int64(bitPattern: va & ~UInt64(0xFFF)) &+ (imm21 << 12))
    }

    private static func adrpRd(_ word: UInt32) -> UInt32? {
        guard (word & 0x9F00_0000) == 0x9000_0000 else { return nil }
        return word & 0x1F
    }

    private static func decodeAddImm64(_ word: UInt32) -> (dst: UInt32, src: UInt32, imm: UInt32)? {
        guard (word & 0xFF80_0000) == 0x9100_0000 else { return nil }
        let shift = (word >> 22) & 0x1
        let imm12 = (word >> 10) & 0xFFF
        return (word & 0x1F, (word >> 5) & 0x1F, shift == 1 ? imm12 << 12 : imm12)
    }

    private static func isLdrRegScaled8(_ word: UInt32, base: UInt32, index: UInt32, dst: UInt32) -> Bool {
        // ldr xt, [xn, xm, lsl #3]: 1111 1000 011m mmmm 0111 10nn nnnt tttt
        let expected: UInt32 = 0xF860_7800 | (index << 16) | (base << 5) | dst
        return word == expected
    }

    private static func isAddRegScaled3(_ word: UInt32, base: UInt32, index: UInt32, dst: UInt32) -> Bool {
        // add xd, xn, xm, lsl #3: 1000 1011 000m mmmm 0000 11nn nnnd dddd
        let expected: UInt32 = 0x8B00_0C00 | (index << 16) | (base << 5) | dst
        return word == expected
    }

    private static func isCondBranch(_ word: UInt32, cond: UInt32) -> Bool {
        (word & 0xFF00_001F) == (0x5400_0000 | cond)
    }

    private static func decodeCondBranch(_ word: UInt32, at offset: UInt64, cond: UInt32) -> UInt64? {
        guard isCondBranch(word, cond: cond) else { return nil }
        var imm19 = Int64((word >> 5) & 0x7_FFFF)
        if (imm19 & (1 << 18)) != 0 { imm19 -= (1 << 19) }
        return UInt64(bitPattern: Int64(bitPattern: offset) + imm19 * 4)
    }

    private static func encodeCondBranch(cond: UInt32, from: UInt64, to: UInt64) -> UInt32? {
        let delta = Int64(bitPattern: to) - Int64(bitPattern: from)
        guard delta.isMultiple(of: 4) else { return nil }
        let words = delta / 4
        guard words >= -(1 << 18), words < (1 << 18) else { return nil }
        return 0x5400_0000 | (UInt32(truncatingIfNeeded: words) & 0x7_FFFF) << 5 | (cond & 0xF)
    }

    private static func decodeTBZ(_ word: UInt32, at offset: UInt64, reg: UInt32, bit: UInt32, isNonZero: Bool) -> UInt64? {
        let op: UInt32 = isNonZero ? 0x3700_0000 : 0x3600_0000
        let b5 = (bit >> 5) & 0x1
        let b40 = bit & 0x1F
        let mask: UInt32 = 0xFF00_001F | (0x1F << 19)
        let expect: UInt32 = op | (b5 << 31) | (b40 << 19) | (reg & 0x1F)
        guard (word & mask) == expect else { return nil }
        var imm14 = Int64((word >> 5) & 0x3FFF)
        if (imm14 & (1 << 13)) != 0 { imm14 -= (1 << 14) }
        return UInt64(bitPattern: Int64(bitPattern: offset) + imm14 * 4)
    }

    private static func encodeTBZ(reg: UInt32, bit: UInt32, isNonZero: Bool, from: UInt64, to: UInt64) -> UInt32? {
        let delta = Int64(bitPattern: to) - Int64(bitPattern: from)
        guard delta.isMultiple(of: 4) else { return nil }
        let words = delta / 4
        guard words >= -(1 << 13), words < (1 << 13) else { return nil }
        let op: UInt32 = isNonZero ? 0x3700_0000 : 0x3600_0000
        let b5 = (bit >> 5) & 0x1
        let b40 = bit & 0x1F
        return op | (b5 << 31) | (b40 << 19) | (UInt32(truncatingIfNeeded: words) & 0x3FFF) << 5 | (reg & 0x1F)
    }

    private static func encodeCBZ(reg: UInt32, isNonZero: Bool, from: UInt64, to: UInt64) -> UInt32? {
        let delta = Int64(bitPattern: to) - Int64(bitPattern: from)
        guard delta.isMultiple(of: 4) else { return nil }
        let words = delta / 4
        guard words >= -(1 << 18), words < (1 << 18) else { return nil }
        let op: UInt32 = isNonZero ? 0x3500_0000 : 0x3400_0000
        return op | (UInt32(truncatingIfNeeded: words) & 0x7_FFFF) << 5 | (reg & 0x1F)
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
