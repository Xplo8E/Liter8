# Hybrid27 Round 7 — `boot-hybrid-sep` Kernel Patch Plan Audit

- **Date:** 2026-12-19
- **Agent:** `kernel-audit` (read-only audit; zero production source files modified)
- **Codebase:** `HEAD` `96fc7e0`
- **Target:** `iPhone11,6` (`d331pap`, `T8020` / `0x8020`), `22H390` (`xnu-11417.140.69.706.66~1/RELEASE_ARM64_T8020`) kernel running `24B156` (iOS 27.2.1) userland
- **Measured Baseline (`22H390` kernelcache, read-only):** `.build/release/liter8 resolve kernel boot-hybrid-sep --json` → **`EXIT=0`**, **`2,051` records**, **`0` overlaps** (matches `ReleaseFixtureTests.swift:607`)
- **Active Device Evidence Cross-Referenced:** Round 5 (`964`-rec), Round 6 (`1,339`-rec), and Round 7 (`2,051`-rec, `19:39:52` boot) reports under `docs/research/` (no live device commands run in this audit).

---

## 1. Executive Summary

The `boot-hybrid-sep` plan composes `boot-sep` (with `KernelHybridAKSPassthroughResolver` replacing the handle-0-only AKS shim) plus **23 extension resolvers** (**24 hybrid resolvers total**) in [KernelPlanResolvers.swift](file:///Users/tretrauit/Documents/code/Liter8/Sources/Liter8Core/Resolvers/Kernel/KernelPlanResolvers.swift#L163-L215). On the real `22H390` kernelcache, it resolves cleanly to `2,051` non-overlapping records.

Round 7 live evidence confirms the major Round 5/6 kernel fixes resolved their target storms (`VMFlags`, `IOSurfaceShared` `map_shared_pair` `0xd0`, `IOSurfaceTransaction`, `Haptics`, `BatteryData.VirtualTemperature`, Skywalk, `IOGPU`). However, this audit found:

1. **Concrete correctness/safety bugs in existing resolvers:** unchecked `copyout` + Mach send-right leak in `IOSurfaceTransaction` `sel[58]`; `psa_dataless_iopolicy` values `>= 4` silently clearing the materialize bit in `PosixSpawn`; Loop 2 in `CoreCapture` unconditionally bypassing all validation failures across all clients; `IOSurface` `set_bulk`/`get_bulk` silently dropping dirty-mask bits `18..21` and zeroing `[0x74..0x9f]`; `IOMFB` `SwapEnd` zeroing `[0x352..0x513]`; `PrivGrant` flattening `filter 0x2b`; permissive `resolvePointer` fallbacks; missing register-clobber/branch tracking in `IOSurfaceShared`; and **no central cave allocator** (only 3 resolvers call `isUnclaimedCave`).
2. **Concrete hot-path performance overhead:** 450-iteration byte-by-byte zeroing loop on every `SwapEnd` (60 Hz), byte-by-byte backward shift in `IOGPU` `s_new_resource`, global `IOLock` + O(384) linear scan on **every `IOSurface::free()`** and fence op (up to 768 iterations under lock in `trap[11]`), and O(N) linear scan in `PrivGrant` on every non-root `priv_check_cred`.
3. **CLI / fixture / test wiring gaps:** `hybrid-mach-msg` is omitted from `Support.swift` and `PatchCommands.swift`; `FixtureManifest.swift` exposes only **4 of 24** hybrid resolvers standalone; **13 of 23** test files lack a real `24B156` rejection test; and **5 of 24** resolvers lack a standalone real-`22H390` test.
4. **Missing/deferred kernel items (still open on Round 7):** `powerd` `bank[0]` missing in `KernelHybridBatteryPackResolver`, `libxpc` `error 0xf` (`mach_port_construct` flags), `kernel-codesign-invalid` (`ppl-allow-invalid` + `vm-map-protect`) on `22H390`, `skywalkctl` `sk_stats_flow_switch` (`0xc40` vs `0xc50`), the 9 new BSD syscalls, Mach trap `63` / MIG `4815`/`4822–4829` (unshimmed in `l8hybrid27.c` as well), ANE/E5 residual compatibility (`mediaanalysisd`/`intelligenceflowd`), and the unresolved high-byte pointer-tag/`Invalid Page` crash class (`Preferences-195402`, `Runner`, `Discord`).

---

## 2. Severity-Ranked Findings (Existing `boot-hybrid-sep` Resolvers & Wiring)

### High

1. **Unchecked `copyout` return value leaks Mach send rights & lies about success (`sel[58]`)**
   - **Location:** [KernelHybridIOSurfaceTransactionResolver.swift](file:///Users/tretrauit/Documents/code/Liter8/Sources/Liter8Core/Resolvers/Kernel/KernelHybridIOSurfaceTransactionResolver.swift#L2101-L2132)
   - **Trigger / precondition:** Any caller invokes `IOSurfaceQueryTransactionList` (`sel[58]`) with a non-NULL, unmapped, misaligned, or read-only `userBuf` while at least one transaction matches. (Note: `userBuf == NULL` *is* guarded at [lines 2015–2016](file:///Users/tretrauit/Documents/code/Liter8/Sources/Liter8Core/Resolvers/Kernel/KernelHybridIOSurfaceTransactionResolver.swift#L2015-L2016) by setting `cap = 0`.)
   - **Consequence:** `q_ser_loop` mints up to `32` Mach send rights in `uc->fOwningTask` (`makeSendRightVA`, line 2107) *before* calling `copyout` (line 2124). Line 2124 ignores `w0`: even on `EFAULT`, `sel58_query` writes `scalarOut[0] = numWritten` (line 2128) and returns `0` (`KERN_SUCCESS`, line 2132), permanently leaking those send rights in the caller's IPC namespace.
   - **Affected build/board:** `22H390` `d331pap`/`d331ap` hybrid boots.
   - **Minimal reproducer / discriminating test:** Append a live unsignaled `IOSurfaceSharedEvent` to a surface via `trap[11]`, then call `sel[58]` with `userBuf = 0x1000` (unmapped), `maxCount = 4`, and inspect return code + `mach_port_names()` count before/after. Fix direction: verify `copyout` return value; on non-zero return, deallocate minted send rights (or return `EFAULT`/`kIOReturnVMError` with `scalarOut[0] = 0`).

2. **No central cave allocator; 11 of 14 caves in the shared `3,354`-word run omit `isUnclaimedCave`**
   - **Location:** Hardcoded `headSlackWords` across `KernelHybrid{Sysctl,IOMFB,HIDEvent,IOSurfaceTransaction,IOGPU,Haptics,PrivGrant,WorkloopFlag,IOSurface,BatteryPack,SkywalkSysctls,DevMotion}Resolver.swift` (measured via `rg -n "headSlackWords|isUnclaimedCave"`). Only `KernelHybridSysctlResolver`, `KernelExecSetuidResolver`, and `KernelAKSSelector7PassthroughResolver` (used by `KernelHybridAKSPassthroughResolver`) call `isUnclaimedCave`.
   - **Trigger / precondition:** Any future `22H390`-like kernel rebuild where `PrivGrant`'s table grows (`table.count > 109` overflows `256w` into `WorkloopFlag` at `1792`), or any new hybrid resolver adds a cave in the `[512..1065)` or `[2816..3354)` ranges. Current gaps measured on `22H390` are as tight as **`23w`**, **`24w`**, **`30w`**, and **`58w`** (see §4).
   - **Consequence:** Silent cave collisions if resolvers run individually or if a kernel update changes table size, caught only when `KernelBootHybridSEPResolver` runs its full offset-set check ([KernelPlanResolvers.swift](file:///Users/tretrauit/Documents/code/Liter8/Sources/Liter8Core/Resolvers/Kernel/KernelPlanResolvers.swift#L207-L213)). Note: `seenOffsets` checks only `record.offset` equality, not byte-range overlap (that is left to `GuardedPatchApplier`).
   - **Discriminating test:** Add a shared `KernelCaveRegistry` (or check byte-range overlap in `KernelBootHybridSEPResolver`), and add a synthetic `PrivGrant` test verifying `table.count == 111` fails closed rather than overlapping `WorkloopFlag`. Also verify `normalKernelExecutableRanges` restricts to `__text` rather than all `__TEXT_EXEC` sections (e.g., [KernelHybridIOMFBResolver.swift](file:///Users/tretrauit/Documents/code/Liter8/Sources/Liter8Core/Resolvers/Kernel/KernelHybridIOMFBResolver.swift#L384-L434)).

3. **`FixtureManifest.swift` & CLI dispatch drift (`hybrid-mach-msg` missing; 20/24 resolvers unreachable standalone in fixtures)**
   - **Location:**
     - [FixtureManifest.swift](file:///Users/tretrauit/Documents/code/Liter8/Sources/Liter8Core/Patching/FixtureManifest.swift#L199-L206): dispatches only `hybrid-sandbox`, `hybrid-shared-region`, `hybrid-mach-msg`, `hybrid-sysctl`, and `boot-hybrid-sep` — the other **20** hybrid resolvers cannot be verified as standalone fixture entries.
     - [Support.swift](file:///Users/tretrauit/Documents/code/Liter8/Sources/Liter8CLI/Support.swift#L52-L74) & [lines 286–354](file:///Users/tretrauit/Documents/code/Liter8/Sources/Liter8CLI/Support.swift#L286-L354) and [PatchCommands.swift](file:///Users/tretrauit/Documents/code/Liter8/Sources/Liter8CLI/PatchCommands.swift#L26-L38): omit `hybrid-mach-msg` (`KernelHybridMachMsgResolver`) completely from CLI help, `resolverGroups["kernel"]`, and `resolveRecords` (even though `FixtureManifest.swift:203` supports it).
   - **Consequence:** Operators cannot run standalone `liter8 resolve kernel hybrid-mach-msg <kc>` to verify `mach_msg2_trap` ABI, and standalone JSON fixture manifests cannot lock individual hybrid resolvers for regression detection.

### Medium

4. **`psa_dataless_iopolicy` flags `>= 4` silently clear `P_VFS_IOPOLICY_MATERIALIZE_DATALESS_FILES`**
   - **Location:** [KernelHybridPosixSpawnResolver.swift](file:///Users/tretrauit/Documents/code/Liter8/Sources/Liter8Core/Resolvers/Kernel/KernelHybridPosixSpawnResolver.swift#L11-L27)
   - **Trigger / precondition:** A `24B156` caller invokes `posix_spawnattr_setdataless_iopolicy_np` with `0x04 | 2` (`6`, materialize with iOS 27 bit `0x04` set).
   - **Consequence:** Replacing `b.hi` with `nop` routes any value `>= 4` into `cmp wA, #2; b.ne clearTarget`, which executes `ldclrh w9, w8, [x8]` and clears bit `0x04` instead of setting it when `(val & 0x3) == 2`. (Values `4`/`5` behave correctly today; `6` would invert semantics.)
   - **Discriminating test:** Verify all `24B156` `libsystem_kernel` / `launchd` encodings of `posix_spawnattr_setdataless_iopolicy_np`; add a negative/semantic test covering `0x04 | 2` if `24B156` defines it. Also note `findNearbyEINVALBlock` ([lines 223–240](file:///Users/tretrauit/Documents/code/Liter8/Sources/Liter8Core/Resolvers/Kernel/KernelHybridPosixSpawnResolver.swift#L223-L240)) is a `0x40`-byte heuristic for already-applied reconstruction, and `[px_sa + 0x98]` is hardcoded.

5. **`CCSetPropertiesValidate` Loop 2 unconditionally bypasses *all* property value validation**
   - **Location:** [KernelHybridCoreCaptureResolver.swift](file:///Users/tretrauit/Documents/code/Liter8/Sources/Liter8Core/Resolvers/Kernel/KernelHybridCoreCaptureResolver.swift#L41-L43), [lines 100–113](file:///Users/tretrauit/Documents/code/Liter8/Sources/Liter8Core/Resolvers/Kernel/KernelHybridCoreCaptureResolver.swift#L100-L113)
   - **Trigger / precondition:** Any CoreCapture client (not just `CCLogPipe` carrying `"UnifiedPolicy"`) sends a property dictionary with an invalid value type or out-of-range field failing `CCSetPropertiesValidateCCObject`.
   - **Consequence:** Rewriting `cbz wFail, <successTarget>` to unconditional `b <successTarget>` suppresses every validation failure across all CoreCapture clients and skips the summary log line while returning `kIOReturnSuccess`.
   - **Discriminating test:** On device, confirm no malformed CoreCapture property dictionary triggers unexpected behavior in `CCPipe::CCSetProperties_Impl`; long-term fix would inject `"UnifiedPolicy"` into the allowlist or filter specifically by key rather than disabling Loop 2 globally.

6. **`IOSurface` `set_bulk`/`get_bulk` silently drops dirty-mask bits `18..21` and zeroes `[0x74..0x9f]`**
   - **Location:** [KernelHybridIOSurfaceResolver.swift](file:///Users/tretrauit/Documents/code/Liter8/Sources/Liter8Core/Resolvers/Kernel/KernelHybridIOSurfaceResolver.swift#L553-L556), [lines 613–617](file:///Users/tretrauit/Documents/code/Liter8/Sources/Liter8Core/Resolvers/Kernel/KernelHybridIOSurfaceResolver.swift#L613-L617)
   - **Trigger / precondition:** `24B156` `CoreVideo` / `ImageIO` / `QuartzCore` sets or reads bulk attachment fields at offsets `0x74..0x8f` (dirty-mask bits `18..21`).
   - **Consequence:** `and x12, x12, #0x3ffff` discards bits `18..21` on `sel[27]`, and `get_bulk` zeroes `[0x74..0x9f]` on `sel[28]`. Exact user-visible metadata impact (e.g., HDR/gain-map/color-space extensions) is **unverified** on `24B156`.
   - **Discriminating test:** Audit `24B156` `IOSurface.framework` `IOSurfaceSetBulkAttachments2` / `GetBulkAttachments` field definitions for bits `18..21` (`0x74..0x83`).

7. **`IOMFB` `SwapEnd` zeroes `[0x352..0x513]` (except `+0x3f0` and `+0x50c..+0x50f`)**
   - **Location:** [KernelHybridIOMFBResolver.swift](file:///Users/tretrauit/Documents/code/Liter8/Sources/Liter8Core/Resolvers/Kernel/KernelHybridIOMFBResolver.swift#L311-L320)
   - **Evidence:** Confirmed by [2026-12-19-hybrid27-round6-ui-compositor.md](file:///Users/tretrauit/Documents/code/Liter8/docs/research/2026-12-19-hybrid27-round6-ui-compositor.md#L100) and [IOS27_A12_IOMFB_AGX_ABI.md](file:///Users/tretrauit/Documents/code/Liter8/docs/research/IOS27_A12_IOMFB_AGX_ABI.md#L22-L27): `24B156` `_kern_SwapSet*` writes brightness, EDR, ambient lux, blit, `CEStrength`/`GCPStrength`, and `SwapSetParams` inside `[0x354..0x456]`, which this shim clears in-place inside the caller's `args->structureInput` buffer. (Note: `22H390` `swap_submit` directly reads only `0x336..0x351` and `0x50c`, so visual impact depends on whether `H11P` consumes any zeroed bytes inside `[0x352..0x513]`.)
   - **Discriminating test:** Diff `22H390` `AppleMobileDispH11P` vs `24B156` `H12P` reads of `[0x352..0x513]` (especially brightness/EDR/IndicatorBrightness/blit fields) and verify EDR/TrueTone behavior on device.

8. **`KernelHybridPrivGrantResolver` flattens `filter 0x2b` attribute checks on `priv=1015`**
   - **Location:** [KernelHybridPrivGrantResolver.swift](file:///Users/tretrauit/Documents/code/Liter8/Sources/Liter8Core/Resolvers/Kernel/KernelHybridPrivGrantResolver.swift#L842-L848)
   - **Trigger / precondition:** Any non-root process holding `override-cpumon` (`priv=1015`) requests the privilege.
   - **Consequence:** `resolveEntitlementNode` falls through `matchIdx` -> `unmatchIdx` for `filter 0x2b` without evaluating the two attribute predicates, widening `priv=1015` to an entitlement-only grant (and only covers `22H390`'s 42 `privID`s — whether `24B156` expects additional `privID`s is unverified).

9. **`scanAuthenticatedWindow` misses register clobbers and control-flow branches**
   - **Location:** [KernelHybridIOSurfaceSharedResolver.swift](file:///Users/tretrauit/Documents/code/Liter8/Sources/Liter8Core/Resolvers/Kernel/KernelHybridIOSurfaceSharedResolver.swift#L598-L716)
   - **Trigger / precondition:** Future compiler output reusing a register in `baseRegs` via `MOVZ`/`MOVK`/`ADRP`/`ADR`/`LDR (lit/reg)`/`ADD (sh=12)`/`SUB`/`CSEL`/`MADD`/non-`MOV` `ORR`/`AND`, or branching past the `autda` result.
   - **Consequence:** Stale register remains in `baseRegs`; if a later instruction accesses offset `0x30..0xb7` of an unrelated struct, it would emit a false-positive offset shift. (Currently verified clean on `22H390` exact 77-record fixture.)
   - **Discriminating test:** Add negative synthetic test placing `MOVZ` / `SUB` / `CSEL` / `B` overwriting `baseReg` before an offset-`0x40` load, and invalidate `rd` on unrecognized instructions writing `rd` or stop at unconditional branches.

### Low / Fragility & Hardening

10. **Permissive `resolvePointer` fallback in `Sandbox` and `PrivGrant`**
    - **Location:** [KernelHybridSandboxResolver.swift](file:///Users/tretrauit/Documents/code/Liter8/Sources/Liter8Core/Resolvers/Kernel/KernelHybridSandboxResolver.swift#L956-L978), [KernelHybridPrivGrantResolver.swift](file:///Users/tretrauit/Documents/code/Liter8/Sources/Liter8Core/Resolvers/Kernel/KernelHybridPrivGrantResolver.swift#L1087-L1109)
    - **Issue:** Falls back to `raw & 0xFFFF_FFFF` as a file offset without validating chained-fixup tag bits (unlike [KernelHybridIOSurfaceResolver.swift](file:///Users/tretrauit/Documents/code/Liter8/Sources/Liter8Core/Resolvers/Kernel/KernelHybridIOSurfaceResolver.swift#L536) checking bit 63). Could mis-decode corrupt/unknown pointer formats instead of failing closed.

11. **`kalloc_type_view` type borrowing in `BatteryPack` and `Haptics`**
    - **Location:** [KernelHybridBatteryPackResolver.swift](file:///Users/tretrauit/Documents/code/Liter8/Sources/Liter8Core/Resolvers/Kernel/KernelHybridBatteryPackResolver.swift#L339-L344), [lines 620–628](file:///Users/tretrauit/Documents/code/Liter8/Sources/Liter8Core/Resolvers/Kernel/KernelHybridBatteryPackResolver.swift#L620-L628); [KernelHybridHapticsResolver.swift](file:///Users/tretrauit/Documents/code/Liter8/Sources/Liter8Core/Resolvers/Kernel/KernelHybridHapticsResolver.swift#L515-L520)
    - **Issue:** Allocates immortal `0x28`-byte `OSMetaClass` objects from `AppleSmartBatteryUserClient` / `AHSTemperatureReporter` `kalloc_type_view`s (checked `kt_size >= 0x28`). Safe as a one-time kext-init leak on `22H390`, but borrows an unrelated class's `kalloc_type` zone slot.

12. **`__DATA` gap selection lacks symbol/fixup check & falls back beyond `__lock_grp..__percpu`**
    - **Location:** [KernelHybridIOSurfaceTransactionResolver.swift](file:///Users/tretrauit/Documents/code/Liter8/Sources/Liter8Core/Resolvers/Kernel/KernelHybridIOSurfaceTransactionResolver.swift#L453-L513)
    - **Issue:** Verified on `22H390`: `__lock_grp..__percpu` is `0x2f94` (`12,180` B) vs `0x2480` (`9,344` B) needed (`2,836` B headroom). However, the resolver checks only `allSatisfy({ $0 == 0 })`, emits zero `PatchRecord`s for the `0x2480`-byte RW reservation, does not verify absence of fixups/references to that range, and silently falls back to *any* zero inter-section gap (including trailing slack after the last file-backed section).

13. **Minor fragile signatures & VA/file-offset assumptions**
    - [KernelHybridVMFlagsResolver.swift](file:///Users/tretrauit/Documents/code/Liter8/Sources/Liter8Core/Resolvers/Kernel/KernelHybridVMFlagsResolver.swift#L284-L294): throws immediately if *any* unrelated `MOVZ Wd, #0x8F60; MOVK Wd, #hi16, LSL #16` is not followed by `TST` + `B.EQ`.
    - [KernelHybridSkywalkSysctlsResolver.swift](file:///Users/tretrauit/Documents/code/Liter8/Sources/Liter8Core/Resolvers/Kernel/KernelHybridSkywalkSysctlsResolver.swift#L983): already-applied branch hardcodes `if step == 0x1C && baseReg == 10`.
    - [KernelHybridIOGPUResolver.swift](file:///Users/tretrauit/Documents/code/Liter8/Sources/Liter8Core/Resolvers/Kernel/KernelHybridIOGPUResolver.swift#L610-L613): assumes first 56-entry dispatch table by file offset is entitled and second is restricted (currently harmless since both receive identical edits).
    - [KernelHybridIOGPUResolver.swift](file:///Users/tretrauit/Documents/code/Liter8/Sources/Liter8Core/Resolvers/Kernel/KernelHybridIOGPUResolver.swift#L834), [line 852](file:///Users/tretrauit/Documents/code/Liter8/Sources/Liter8Core/Resolvers/Kernel/KernelHybridIOGPUResolver.swift#L852) and [KernelHybridWorkloopFlagResolver.swift](file:///Users/tretrauit/Documents/code/Liter8/Sources/Liter8Core/Resolvers/Kernel/KernelHybridWorkloopFlagResolver.swift#L1008-L1033): pass file offset instead of VA to branch decoding (safe only inside a constant-slide segment).

---

## 3. Performance Regressions / Hot-Path Overhead

| Severity | Resolver & Line | Hot Path | Overhead / Regression | Improvement Idea |
| --- | --- | --- | --- | --- |
| **Medium** | [KernelHybridIOSurfaceTransactionResolver.swift](file:///Users/tretrauit/Documents/code/Liter8/Sources/Liter8Core/Resolvers/Kernel/KernelHybridIOSurfaceTransactionResolver.swift#L1745-L1771), [L1834–L1904](file:///Users/tretrauit/Documents/code/Liter8/Sources/Liter8Core/Resolvers/Kernel/KernelHybridIOSurfaceTransactionResolver.swift#L1834-L1904), [L2045–L2076](file:///Users/tretrauit/Documents/code/Liter8/Sources/Liter8Core/Resolvers/Kernel/KernelHybridIOSurfaceTransactionResolver.swift#L2045-L2076), [L2295–L2328](file:///Users/tretrauit/Documents/code/Liter8/Sources/Liter8Core/Resolvers/Kernel/KernelHybridIOSurfaceTransactionResolver.swift#L2295-L2328) | Every `IOSurface::free()` (once `gLock != NULL`), `trap[11]`, `sel[58]`, `trap[12]` | Single global `IOLock` acquired on every `IOSurface::free()` even for surfaces with zero transactions; linear scan of all `384` nodes (`9,216` B = `144` cache lines; up to `768` iterations in `trap[11]` `a_scan`+`a_rescan`); calls `getSignaledValue` (`eventRef->fEvent`) while holding `gLock` in `pruneUnderLock`. | Add an atomic `activeCount` fast path (skip lock when `0`) or small hash bucket / per-surface Bloom bit; check signaled state outside lock if feasible. |
| **Medium** | [KernelHybridIOMFBResolver.swift](file:///Users/tretrauit/Documents/code/Liter8/Sources/Liter8Core/Resolvers/Kernel/KernelHybridIOMFBResolver.swift#L314-L318) | `IOMFB::SwapEnd` (~60 Hz, every display frame) | Byte-by-byte `strb wzr, [x12], #1; cmp; b.lo` loop executes **`450` iterations** (`0x514 - 0x352 = 0x1c2`) per frame; also unaligned 2-byte-aligned `ldr w11, [x12]` at `+0x52e` (line 313). | Use `stp xzr, xzr` (~28 iterations + 2-byte head/tail). |
| **Low–Med** | [KernelHybridIOGPUResolver.swift](file:///Users/tretrauit/Documents/code/Liter8/Sources/Liter8Core/Resolvers/Kernel/KernelHybridIOGPUResolver.swift#L977-L985) | Every `IOGPU` `s_new_resource` allocation | Shifts `out[0x18..outSize-8]` backward **1 byte at a time** (5 insns/byte, ~280+ insns for `0x58`, O(N) in driver `extra`). | Copy 8 bytes at a time backward (`ldr x12`/`str x12` + small byte tail). |
| **Low** | [KernelHybridPrivGrantResolver.swift](file:///Users/tretrauit/Documents/code/Liter8/Sources/Liter8Core/Resolvers/Kernel/KernelHybridPrivGrantResolver.swift#L892-L897) | Every non-root `priv_check_cred` | O(N) (`42` entries on `22H390`) linear scan with no sorted early-exit (`b.hi L_deny`) or binary search. | Add `b.hi L_deny` (table is sorted) or binary search (1–2 extra words). |
| **Low (Inherent)** | [KernelHybridIOSurfaceSharedResolver.swift](file:///Users/tretrauit/Documents/code/Liter8/Sources/Liter8Core/Resolvers/Kernel/KernelHybridIOSurfaceSharedResolver.swift#L45-L50) | `IOSurfaceShared` slab allocation & access | Slot stride `0xb8 -> 0xd0` reduces density `89 -> 78` slots per 16 KiB slab (~12.4% slab memory); `+4` shift turns `0x34/0x54/0x74` (16B) and `0x64/0x6c/0x84` (8B) into unaligned `ldur`/`stur` (some crossing 64B cache lines). | Inherent to `24B156` ABI; cannot avoid while keeping `24B156` userland. |
| **Negligible** | [KernelHybridSysctlResolver.swift](file:///Users/tretrauit/Documents/code/Liter8/Sources/Liter8Core/Resolvers/Kernel/KernelHybridSysctlResolver.swift#L415-L475) | Every `sysctlbyname` (`name2oid`) | ~8 insns fast-path when `strlen != 39`, ~40 insns max when `strlen == 39`. | Fine as-is. |

*(No excessive kernel logging (`printf`/`IOLog`/`os_log`) was introduced by any of the 24 hybrid resolvers. `CoreCapture` skips a summary log on bypassed errors.)*

---

## 4. Measured `22H390` Cave Map & Record Breakdown (`2,051` Records, `0` Overlaps)

Measured directly against `/Users/tretrauit/Documents/code/firmware-research/22H390/fixture-root/offsets/22H390/kernelcache.release.iphone11.bin` (`EXIT=0`):

- **Longest zero run in `com.apple.kernel.__TEXT_EXEC,__text`:** `0xe48b98..0xe4c000` (`3,354` words = `13,416` B)
- **Secondary cave:** `kernel.aks.sep.hybrid-passthrough` at `0xe45d94..0xe46000` (`155` words, tail-allocated via `KernelAKSSelector7PassthroughResolver.resolvePaddingCave` with `isUnclaimedCave`).
- **`__DATA` inter-section gap (`__lock_grp..__percpu`):** `vm 0xfffffff00a3cd06c..0xfffffff00a3d0000` (`fo 0x33c906c..0x33cc000`), **`0x2f94` (`12,180` B)**; `IOSurfaceTransaction` uses `0x2480` (`9,344` B) after 64B alignment/head guard.
- **`SHARED_REGION_SIZE_ARM64` (`0x180000000`, `0xB261_07E0`):** exactly **3** hits in `com.apple.kernel.__TEXT_EXEC,__text` (`0xf97398` patched, `0xf9739c` intentionally untouched base, `0x13383e8` patched) and **0** hits outside `__text`.

| Word Range in `0xe48b98..0xe4c000` | Words | Gap Before | File Offset Range | Owner | `isUnclaimedCave`? |
| --- | ---: | ---: | --- | --- | --- |
| `[  64.. 109)` | 45w | 64w | `0xe48c98..0xe48d4c` | `kernel.hybrid-sysctl` | Yes |
| `[ 256.. 275)` | 19w | 147w | `0xe48f98..0xe48fe4` | `kernel.hybrid-iomfb` | No |
| `[ 512.. 681)` | 169w | 237w | `0xe49398..0xe4963c` | `kernel.hybrid-hid-event` | No |
| `[ 704.. 994)` (max `320w` -> `1024`) | 290w | **23w** | `0xe49698..0xe49b20` | `kernel.hybrid-iosurface-transaction` (A) | No |
| `[1024..1065)` | 41w | **30w** | `0xe49b98..0xe49c3c` | `kernel.hybrid-iogpu` | No |
| `[1280..1314)` | 34w | 215w | `0xe49f98..0xe4a020` | `kernel.hybrid-haptics` | No |
| `[1536..1657)` (`table.count=42`) | 121w | 222w | `0xe4a398..0xe4a57c` | `kernel.hybrid-priv-grant` | No (**risk if `>109`**) |
| `[1792..1820)` | 28w | 135w | `0xe4a798..0xe4a808` | `kernel.hybrid-workloop-flag` | No |
| `[2048..2128)` | 80w | 228w | `0xe4ab98..0xe4acd8` | `kernel.hybrid-iosurface` | No |
| `[2304..2434)` | 130w | 176w | `0xe4af98..0xe4b1a0` | `kernel.hybrid-battery-pack` | No |
| `[2560..2678)` | 118w | 126w | `0xe4b398..0xe4b570` | `kernel.hybrid-skywalk-sysctls` | No |
| `[2816..2856)` | 40w | 138w | `0xe4b798..0xe4b838` | `kernel.hybrid-devmotion` | No |
| `[2880..3221)` (max `384w` -> `3264`) | 341w | **24w** | `0xe4b898..0xe4bdec` | `kernel.hybrid-iosurface-transaction` (B) | No |
| `[3279..3354)` | 75w | **58w** | `0xe4bed4..0xe4c000` | `kernel.exec-handle-sugid` | Yes |

**Note:** `tail free = 0w`. Any future resolver needing `> 228w` in this run will not fit in a single contiguous gap without refactoring or locating a second zero run in `com.apple.kernel.__TEXT_EXEC,__text`.

**Total `boot-hybrid-sep` record counts by family:** `kernel.aks: 156`, `kernel.amfi: 13`, `kernel.credential-manager: 50`, `kernel.debugger: 2`, `kernel.exception-port: 1`, `kernel.exec-handle-sugid: 77`, `kernel.hybrid-battery-pack: 134`, `kernel.hybrid-corecapture: 2`, `kernel.hybrid-devmotion: 43`, `kernel.hybrid-haptics: 29`, `kernel.hybrid-hid-event: 175`, `kernel.hybrid-iogpu: 50`, `kernel.hybrid-iomfb: 21`, `kernel.hybrid-iosurface: 85`, `kernel.hybrid-iosurface-shared: 77`, `kernel.hybrid-iosurface-transaction: 634`, `kernel.hybrid-mach-port-guard: 2`, `kernel.hybrid-posix-spawn: 1`, `kernel.hybrid-priv-grant: 122`, `kernel.hybrid-sandbox: 3`, `kernel.hybrid-shared-region: 2`, `kernel.hybrid-skywalk-metadata: 15`, `kernel.hybrid-skywalk-pbufpool: 1`, `kernel.hybrid-skywalk-schema: 32`, `kernel.hybrid-skywalk-sysctls: 190`, `kernel.hybrid-sysctl: 46`, `kernel.hybrid-vm-flags: 5`, `kernel.hybrid-workloop-flag: 34`, `kernel.identity: 2`, `kernel.mount-common: 3`, `kernel.panic: 4`, `kernel.persona: 2`, `kernel.ppl: 3`, `kernel.sandbox: 11`, `kernel.sep: 7`, `kernel.usb: 2`, `kernel.valeria: 15` (`= 2,051`).

---

## 5. Missing, Deferred, or Still-Open Kernel Items (`PORT_PLAN` + `GAPS` + Round 5–7)

Comparing [IOS27_A12_PORT_PLAN.md](file:///Users/tretrauit/Documents/code/Liter8/docs/plans/IOS27_A12_PORT_PLAN.md), [IOS27_A12_KERNEL_USERLAND_GAPS.md](file:///Users/tretrauit/Documents/code/Liter8/docs/research/IOS27_A12_KERNEL_USERLAND_GAPS.md), Round 5/6/7 live reports, `device/hybrid27fix/l8hybrid27.c`, and `HEAD` `96fc7e0`:

| Item | Planned / Source | Status in `HEAD` (`96fc7e0`) | Observed Impact & Next Discriminating Check |
| --- | --- | --- | --- |
| **`kernel-codesign-invalid` (`ppl-allow-invalid` + `vm-map-protect`) on `22H390`** | `GAPS.md` §3.4, `PORT_PLAN.md` §2 #7 | **DEFERRED / ABSENT** ([FirmwareProfile.swift](file:///Users/tretrauit/Documents/code/Liter8/Sources/Liter8Core/Profiles/FirmwareProfile.swift#L128-L189), [KernelCodeSigningResolver.swift](file:///Users/tretrauit/Documents/code/Liter8/Sources/Liter8Core/Resolvers/Kernel/KernelCodeSigningResolver.swift#L34-L42)) | `MSHookFunction` / RWX JIT still fault (`CODESIGNING / Invalid Page`) under A12 PPL; only `DYLD_INTERPOSE` + ObjC swizzling work. |
| **9 new BSD syscalls (`148 pipe2`, `149 dup3`, `164 funmount`, `214 fchflagsat`, `215 getumask`, `246 aio_readv`, `247 aio_writev`, `249 fsctlat`, `352 guarded_ftruncate_np`)** | `GAPS.md` §2.1, `R5` §4, `PORT_PLAN.md` §2 #7 | **DEFERRED / ABSENT** in both kernel resolvers and `l8hybrid27.c` (`rg` verified 0 matches) | Risk of `ENOSYS`/`SIGSYS` if any `24B156` daemon or 3rd-party app calls them; none proven hit yet on active boots. |
| **Mach trap `63` (`mach_vm_reclaim_update_kernel_accounting_trap`) & MIG `4815`/`4822–4829` (+ `235`, `2815`, `2891`, `3632`/`3633`, `3833`, `4903`/`4904`, `866900–866902`)** | `GAPS.md` §2.2–2.3, `PORT_PLAN.md` §2 #7 | **DEFERRED / ABSENT** in both kernel resolvers and `l8hybrid27.c` (`rg` verified 0 matches) | `libmalloc` deferred reclamation appears to tolerate `-302`/`-303` fallback (unverified explicitly); `4815` `infoCnt` (`19` vs `21`) remains unverified. |
| **`mach_port_construct` flag drift (`0xe00`/`0xf000` vs `0x1fc00`)** | `R5` §5.1, `R6` §2.12, `R7` §4.10 | **UNFIXED / OPEN** | `libxpc` `Failed to derive connection port; error 0xf` still fires: `48/15s` (R5) → `14/15s` (R6) → **`10/15s` (R7)** (`chronod`, `ckdiscretionaryd`, `cloudd`). Needs trace of `22H390` `mach_port_construct` callees returning `KERN_INVALID_NAME (15)`. |
| **`powerd` `bank[0]` in `AppleSmartBatteryPack`** | `R6` §2.9, `R7` §1 & §3 | **PARTIAL** (`VirtualTemperature` fixed; `bank[0]` **OPEN**) | `dasd` `VirtualTemperature` cleared (`50/15s` → `0/15s`), but `powerd[51]` still emits `_readPackAndBankBatteryData: bank[0] not found in IORegistry (bankCount=1)` (`1 err/15s` on R7). Needs disassembly of `24B156` `powerd`. |
| **`kern.osversion` / `kern.osproductversion` / `kern.osrelease`, `kern.userspacereboot*`, `hw.optional.arm.caps`** | `GAPS.md` §2.4 | **NOT IN KERNEL / NOT IN `l8hybrid27.c`** (`hw.jetsam_properties_product_type` & `hw.mempath` *are* in `l8hybrid27.c`) | Kernel still reports `22H390` / `18.7.12` / `24.6.0` (only `/RELEASE_ARM64_` -> `/PATCHED_ARM64_`). Check whether `l8reboot` warm PID 1 re-exec or frameworks care about `kern.osversion`/`userspacereboot*`. |
| **ANE / CoreML E5 (`ANEDeviceProperty{BondedModeSupported,NumANEs}`, `h11` vs `h12`)** | `R6` §2.2, `R7` §1 & §3 | **PARTIAL / UNVERIFIED** | R6 storm (`3,241 err/15s`) cleared to `0` on `ANECompilerService`/`aned` in R7, **but** `mediaanalysisd` still logs `Failed to find precompiled E5 bundle` / `.functionName`, and `intelligenceflowd` hits `MADService.EmbeddingError Code=2/3`. |
| **`skywalkctl flow-switch` (`sk_stats_flow_switch` `0xc40` vs `0xc50`)** | `R7` comms report | **UNFIXED** (diagnostic tool mismatch) | TCP live traffic works (`tcp_err60=0` in R7), but `skywalkctl flow-switch` fails with struct-size mismatch. |
| **Cellular PCIe Skywalk (`AppleBasebandPCISkywalkLogicalLink=0`, `QMAPControl=0`)** | `AGENTS.md`, `R7` comms report | **UNFIXED** (known gap) | `pdp_ip0..7` down; causes `Preferences` `PSUICarrierSpaceManager` `0x8BADF00D` watchdogs (`194406`, `195220`). Root cause (kernel vs `CommCenter` vs carrier) unverified. |
| **`IOSurface` `bulkAttachments` `0x74..0x9f` / `dirtyMask` bits `18..21` & `IOMFB` `SwapEnd` `[0x352..0x513]`** | §2 #6 & #7 above, `R6` ui-compositor | **PARTIAL** | See §2 #6 and #7. |
| **Pointer-tag / `Invalid Page` crash class (`Preferences-195402`, `Runner`, `Discord`)** | `R5` §2.1, `R6` §2.5, `R7` §4.2 | **UNRESOLVED / UNVERIFIED** | `FAR=0x2000000c0ebf8000` / `0x70000000...` / `0x68000000...` / `0x48000000...` — could be tweak/RootHide OR `22H390`-kernel/`24B156`-`libobjc`/PAC/shared-region mismatch. Needs `lhook`/ElleKit-off A/B test. |
| **`tfp0` in `boot-hybrid-sep`** | `KernelPlanResolvers.swift:145-164` | **ABSENT** (by design; `boot-sep-tfp0` exists separately) | `22H390` `tfp0` is resolver-verified only (runtime unverified per `FirmwareProfile.swift:182-187`). |
| **`APFS` `apfs_graft` / `SYSTEM_GRAFT_4K_OBJS` & `LC_BUILD_VERSION` `minos 27.0.0` & `ARMv8.4` DSC scan** | `GAPS.md` §1.2, §2.6, §3.3 | **Bypassed / resolved in practice** | Unpacked Preboot Cryptex avoids raw `graftdmg`; `24B156` `d431ap` binaries boot and execute on `T8020`. No kernel patch needed. |
| **Already-resolved items (confirmed in `R7` `2,051`-rec report)** | `R5`/`R6`/`R7` | **FIXED** | `VM_FLAGS_GUARD_OBJECT_OPTOUT` (Spotlight/assetsd/maild healthy), `IOSurfaceShared` `map_shared_pair` `0xd0` (`.cold.4`/`PosterBoard` gone), `IOSurfaceTransaction` (`0` `backboardd` faults), `Haptics` (`hapticd` `active=1`), `VirtualTemperature` (`0` `dasd` errors), `Skywalk` (`tcp_err60=0`), `CoreCapture`/Wi-Fi (`en0` UP). |

*(Note: `KernelHybridMachMsgResolver` checks only `mach_msg2_trap`'s `0x0000_001f_0fb7_dbbf` mask and validator; it does not check `mach_port_construct` or any other IPC trap/MIG changes. Also `chronod` `query_displays()` at boot+37s and `gpsd` `exit=255` were traced in [2026-12-19-hybrid27-round6-chronod-gpsd.md](file:///Users/tretrauit/Documents/code/Liter8/docs/research/2026-12-19-hybrid27-round6-chronod-gpsd.md) to userland startup timing / normal `_exit(-1)`, with no kernel defect proven.)*

---

## 6. Test & Negative-Coverage Audit (All 23 Hybrid Test Files)

Verified via direct inspection of `Tests/Liter8CoreTests/Resolvers/Kernel/KernelHybrid*.swift`, `Tests/Liter8CoreTests/KernelHybridIOSurfaceResolverTests.swift`, and [ReleaseFixtureTests.swift](file:///Users/tretrauit/Documents/code/Liter8/Tests/Liter8CoreTests/Resolvers/ReleaseFixtureTests.swift#L594-L651):

- **Real `22H390` standalone test present:** **18/23 files** (`19/24` resolvers). **Missing standalone real-`22H390` test (5 resolvers):** `KernelHybridAKSPassthroughResolver`, `KernelHybridSharedRegionResolver`, `KernelHybridMachMsgResolver`, `KernelHybridMachPortGuardResolver`, `KernelHybridSysctlResolver` (covered only indirectly via `ReleaseFixtureTests.test22H390BootHybridSEPComposesAndAppliesAllRecords()`).
- **Real `24B156` rejection test present:** **10/23 files** (`DevMotion`, `Haptics`, `IOSurfaceShared`, `IOSurfaceTransaction`, `SkywalkMetadata`, `SkywalkPbufpool`, `SkywalkSchema`, `SkywalkSysctls`, `VMFlags`, `WorkloopFlag`). **Missing real-`24B156` rejection test (13/23 files / 14 resolvers):** `AKS` (mentions `24B156` only in a synthetic comment), `BatteryPack`, `CoreCapture`, `HIDEvent`, `IOGPU`, `IOMFB`, `IOSurface`, `M2` (`SharedRegion` + `MachMsg`), `MachPortGuard`, `PosixSpawn`, `PrivGrant`, `Sandbox`, `Sysctl`.
- **Specific missing negative/behavior tests tied to §2 findings:**
  1. `KernelHybridIOSurfaceTransactionResolverTests.swift`: no emulated/behavior check for `copyout` failure (`EFAULT`) leaking send rights in `sel[58]`.
  2. `KernelHybridPosixSpawnResolverTests.swift`: no semantic check for `0x04 | 2` (`6`) and no test covering already-applied reconstruction when `findNearbyEINVALBlock` sees `0` or `2` matches.
  3. `KernelHybridIOSurfaceSharedResolverTests.swift`: no negative test for `MOVZ`/`SUB`/`CSEL`/branch clobbering a tracked `baseReg` inside `scanAuthenticatedWindow`.
  4. `KernelHybridPrivGrantResolverTests.swift`: no test for `filter 0x2b` policy semantics or `table.count > 109` cave collision with `WorkloopFlag`.
  5. `KernelHybridCoreCaptureResolverTests.swift`: no test distinguishing `"UnifiedPolicy"` from malformed values in unrelated CoreCapture clients.
  6. `ReleaseFixtureTests.swift:610-634`: checks `count == 2051` and 21 representative IDs, omitting explicit assertions for `IOSurface`, `HIDEvent`, `IOMFB`, `CoreCapture`, `IOGPU`, `PosixSpawn`, `Sysctl`, and `AKS`.
  7. `KernelHybridSandboxResolverTests.swift` / `PrivGrant`: no negative test for malformed high-tag non-`0xFFFF` pointers hitting `resolvePointer`'s `raw & 0xFFFF_FFFF` fallback.
  8. No standalone `FixtureManifest` verification tests for 20 of the 24 hybrid resolvers.

---

## 7. Unverified / Hardware-Only Items & Recommended Order

1. **Not verified in this read-only audit (no device commands or `swift test` executed):**
   - Runtime execution of `sel[58]` with an invalid non-NULL `userBuf` (send-right leak proof on hardware).
   - Whether `24B156` calls any of the 9 new BSD syscalls, MIG `4815`/`4822–4829`, or `posix_spawnattr_setdataless_iopolicy_np(0x04 | 2)` during interactive workloads.
   - Visual/color parity impact of `IOSurface` `dirtyMask` bits `18..21` and `IOMFB` `SwapEnd` `[0x352..0x513]` (HDR, EDR, TrueTone).
   - Exact root cause of `Preferences-195402` / `Runner` / `Discord` high-byte pointer corruption, `powerd` `bank[0]`, `libxpc` `0xf`, `mediaanalysisd` E5/OOM, and `ResetCounter` `wdog,reset_in1`.
   - Performance impact under sustained UI/game load of `IOSurfaceTransaction`'s global `IOLock` + O(384) scan, `IOMFB`'s 450-iteration byte loop, and `IOGPU`'s byte-by-byte shift.
2. **Highest-ROI follow-up order:**
   1. Fix `sel[58]` unchecked `copyout` return value & send-right leak (`KernelHybridIOSurfaceTransactionResolver.swift:2124`).
   2. Triage `powerd` `bank[0]` (`KernelHybridBatteryPackResolver`) and `libxpc` `error 0xf` (`mach_port_construct`).
   3. Replace hardcoded `headSlackWords` with a checked cave allocator / byte-range overlap check and expose `hybrid-mach-msg` in `Support.swift` + `PatchCommands.swift` (+ remaining resolvers in `FixtureManifest.swift`).
   4. Optimize `IOMFB` `SwapEnd` (`stp xzr, xzr`), `IOGPU` `s_new_resource` (8-byte copy), `IOSurfaceTransaction` `hasTransactions` fast path, and `PrivGrant` early-exit (`b.hi L_deny`).
   5. Backfill the missing real-`24B156` / real-`22H390` / §2 negative tests.
