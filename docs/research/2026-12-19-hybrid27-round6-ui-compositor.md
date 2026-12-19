# Hybrid iOS 27.2.1 (`24B156`) on `22H390` (`iPhone11,6` / `d331pap`) — Round 6: UI Compositor Flicker & App-Launch Graphics Glitches

- **Date:** 2026-12-19
- **Worker:** `ui-compositor-flicker` (Phase 1 research & root-cause design; no shared source files modified)
- **Target:** `iPhone11,6` (`d331pap`, A12) booting `24B156` (iOS 27.2.1) userland on `22H390` (iOS 18.7.12) kernel/SEP (`1339`-record `boot-hybrid-sep` in `work-d331pap-hybrid27/patch-records/boot-kernel.json`, including `kernel.hybrid-iogpu: 50`, `kernel.hybrid-iomfb: 21`, `kernel.hybrid-iosurface: 85`, `kernel.hybrid-iosurface-shared: 76`)
- **Symptoms:**
  1. Dragging an app from foreground to Recents flickers continuously until the animation completes.
  2. Opening apps shows small graphics glitches.

---

## Executive Summary

| Priority | Finding | Evidence Level | Impact on Reported Symptoms |
| --- | --- | --- | --- |
| **P0 (Primary Root Cause)** | **`22H390` `com.apple.iokit.IOSurface` lacks `24B156`'s `IOSurfaceTransaction` and `IOSurfaceSignalEvent` kernel ABI (`trap[10]`, `trap[11]`, `trap[12]`, `sel[57..59]`).** `24B156` `QuartzCore` uses these entry points for cross-process `MTLSharedEvent` / `IOSurfaceSharedEvent` GPU completion fences across `CA::CASharedEvent`, `CA::OGL::MetalContext`, `CAMetalDrawable`, and `CAMetalLayer`. | Exhaustive dispatch/trap diff (`22H390` vs `24B156`), `IOSurface.framework` & `QuartzCore` disassembly, `kc24.bin` disassembly, and prior Round 5 live log (`580` `IOSurfaceQueryTransactionList` `<Fault>` lines / `15s` in `backboardd`). | **Directly explains both symptoms.** GPU completion fences written by apps/`SpringBoard`/`CAMetalDrawable` are dropped (`trap[11]`, `trap[10]`), and `backboardd` receives empty event lists (`sel[58]`), compositing live animated `IOSurface`s without waiting for GPU rendering to complete. |
| **P1 (Secondary / Unverified Gap)** | **`KernelHybridIOMFBResolver` zeroes `SwapEnd` bytes `[0x352..0x513]` except `0x3f0` and `0x50c..0x50f`.** `24B156` `IOMobileFramebuffer` `_kern_SwapSet*` writes brightness/EDR/ambient-lux/blit/params fields inside `[0x354..0x456]`, though `22H390` `swap_submit` (`0x2b86e60`) directly reads only `0x336, 0x337, 0x338, 0x34d, 0x34e, 0x34f, 0x351, 0x50c` and `AppleMobileDispH11P` computes `+0x352` internally from `+0x351`. | Exhaustive `59`-entry dispatch diff (`IOMobileGraphicsFamily`) + `otool` scan of `24B156` `IOMobileFramebuffer` + `r2` disassembly of `H11P`/`H12P`/`swap_submit`. | **Not proven to cause Recents flicker**, but a real brightness/EDR/blit parity gap in `KernelHybridIOMFBResolver` (zeroed fields) that should be tracked separately. |
| **P2 (Secondary)** | **`QuartzCore.framework/default.metallib` lacks an A12 (`g11p`) precompiled slice** (`air64_v29` + A13 `g12p` only; `default.pipelinelib/` empty on live device). | Live `/rootfs/System/Library/Frameworks/QuartzCore.framework/` inspection + Round 3 `boot590` capture (`46` `<Fault>` misses, `39/39` AIR JIT compile successes in `1.3s`). | Adds boot/first-use shader compile latency and fault noise; not shown to drop frames or flicker continuously. |
| **Cross-track (Ruled Out / Flagged)** | `IOGPUDeviceUserClient` `s_submit_command_buffers` (`24B156` `sel[25]` -> `22H390` `sel[26]`) and `trap[0]` fast path return `outStatus` (`[queue + 0x520]`, `0` or `4`); zeroing it is benign for normal submits. Live CrashReporter shows separate Metal/IOGPU aborts in `Photos`, `PosterBoard`, and `MapKit.SnapshotService` (flagged below). | `kc22`/`kc24` dispatch + handler disassembly, `IOGPU.framework` disassembly, live `.ips` stack traces. | `Photos`/`PosterBoard`/`MapKit.SnapshotService` aborts are separate cross-track bugs (`thumbnails-iosurface-img`, `maps-weather-findmy`), not `backboardd` compositor sync. |

---

## 1. Live Device Verification

SSH inspection on port `2248` confirmed:
- Device running `27.2.1` (`24B156`) userland on `xnu-11417.140.69.706.66~1/PATCHED_ARM64_T8020` (`iPhone11,6`), `1339`-record `boot-kernel.json` active (`kernel.hybrid-iogpu: 50`, `kernel.hybrid-iomfb: 21`, `kernel.hybrid-iosurface: 85`, `kernel.hybrid-iosurface-shared: 76`).
- Live `/rootfs/System/Library/Extensions/AGXMetalA12.bundle/` contains the reconstructed `4,985,568`-byte `AGXMetalA12` binary and regular-file `ds.g11p` (`1,143,472` bytes).
- Live `/rootfs/System/Library/Frameworks/QuartzCore.framework/` contains the `8,682,464`-byte `default.metallib` and an empty `default.pipelinelib/` directory.
- Live CrashReporter (`/rootfs/var/mobile/Library/Logs/CrashReporter/`) contains **zero** `backboardd` or `SpringBoard` crashes from the current boot, while containing recent GPU/Metal aborts in other apps (Section 5).
- Live `idevicesyslog` sampling while the screen was idle was dominated by `mediaanalysisd`/`ANECompilerService`/`assetsd`/`audiomxd` (`VirtualAudioDevice_Default`); no active `swap_end` failure or `Metal failed to load render pipeline` line appeared during the idle window. The Round 5 live audit (`docs/research/2026-12-19-hybrid27-round5-system-audit.md`) previously recorded **`580` `backboardd` `<Fault>: IOSurfaceQueryTransactionList got non-success return from kernel` events in `15s` (`~38.7/s`)** during active UI.

---

## 2. Primary Root Cause: Missing `IOSurface` `trap[10..12]` and `sel[57..59]` (`IOSurfaceTransaction` + `IOSurfaceSignalEvent`)

### 2.1 Exhaustive `22H390` vs `24B156` `com.apple.iokit.IOSurface` ABI Diff

Comparing `com.apple.iokit.IOSurface` in `22H390` (`kernelcache.release.iPhone11,2_4_6`) and `24B156` (`kc24.bin`):

- **`IOExternalMethodDispatch2022` tables (`stride = 40`):**
  - `22H390` (`primary @ 0xdc04c0`, `restricted @ 0xdc0da8`): **`57` entries (`0..56`)** — `externalMethod` at `0x2cf20c0` enforces `mov w4, #0x39`.
  - `24B156` (`primary @ 0x1070520`): **`60` entries (`0..59`)** — `externalMethod` at `0x2c0d400` enforces `mov w4, #0x3c`.
  - Across `sel[0..56]`, **only `sel[27]` and `sel[28]` (`0x90 -> 0xa0`) differ** (already bridged by `KernelHybridIOSurfaceResolver`).
  - **New in `24B156`:**
    - `sel[57]` (`0x2c086d8`): `si=4, bi=0, so=0, bo=0` -> `s_append_transaction` (`0x2c0edbc`)
    - `sel[58]` (`0x2c086f8`): `si=5, bi=0, so=3, bo=0` -> `s_query_transaction_list` (`0x2c0f01c`)
    - `sel[59]` (`0x2c0879c`): `si=1, bi=0, so=0, bo=0` -> `s_prune_transaction_list` (`0x2c0efbc`)
- **`IOExternalTrap` tables (`stride = 24`):**
  - `22H390` (`entitled @ 0xdc1690`, `restricted @ 0xdc1780`): **`10` entries (`0..9`)** — `getTargetAndTrapForIndex` at `0x2cf20d4` checks `cmp w2, #9; b.hi returnNull`.
  - `24B156` (`entitled @ 0x10717e0`, `restricted @ 0x1071918`): **`13` entries (`0..12`)** — `getTargetAndTrapForIndex` at `0x2c0d414` checks `cmp w2, #0xc; b.hi returnNull`.
  - **New in `24B156` (all three identical in entitled and restricted tables):**
    - `trap[10]` (`0xa`, `0x2c08884` -> `0x2c0c7fc`): `signal_event(this, surfaceID, port, value, mode)` (mode `0` or `2`; `2` invokes `IOSurfaceSharedEvent::signal(value)` directly via `0x2bef754`).
    - `trap[11]` (`0xb`, `0x2c0888c` -> `0x2c0edbc`): `append_transaction(this, surfaceID, port, value, isWrite != 0)`.
    - `trap[12]` (`0xc`, `0x2c0889c` -> `0x2c0efbc`): `prune_transaction_list(this, surfaceID)`.
- **Userland `24B156` `IOSurface.framework` (`dyld_shared_cache_arm64e.17`) dispatch verification:**
  - `_IOSurfaceClientSignalEvent` (`0x1c350d5fc`): calls **`IOConnectTrap4(conn, 0xa, surfaceID, port, value, mode)`** (`trap[10]`).
  - `_IOSurfaceClientAppendTransaction` (`0x1c350dad0`): calls **`IOConnectTrap4(conn, 0xb, surfaceID, port, value, isWrite)`** (`trap[11]`; `sel[57]` has `0` call sites in `IOSurface.framework`).
  - `_IOSurfaceClientPruneTransactionList` (`0x1c350db30`): calls **`IOConnectTrap1(conn, 0xc, surfaceID)`** (`trap[12]`; `sel[59]` has `0` call sites in `IOSurface.framework`).
  - `_IOSurfaceClientQueryTransactionList` (`0x1c3506424`): calls **`IOConnectCallMethod(conn, 0x3a, scalarIn, 5, NULL, 0, scalarOut, &scalarOutCnt /*3*/, NULL, NULL)`** (`sel[58]`), where:
    - `scalarIn[0]` = `surfaceID`
    - `scalarIn[1]` = `userBuf` (array of `IOSurfaceTransactionSerialized`, `0x18` bytes each)
    - `scalarIn[2]` = `maxCount` (`uint64_t`)
    - `scalarIn[3]` = `mode` (`0` = reads/writes per `0x2bf9198` filter: bit `0` = `isWrite`, bit `1` = `includeReadOnly/filter`)
    - `scalarIn[4]` = `includeWrites != 0`
    - `scalarOut[0]` = `numWritten`, `scalarOut[1]` = `totalMatching`, `scalarOut[2]` = `totalAll`
  - `IOSurfaceTransactionSerialized` (`0x18` = `24` bytes, verified in `0x2c17260..0x2c17298` and `-[IOSurfaceTransactionListImpl eventPortAtIndex:]` at `0x1c350b860`):
    - `+0x00`: `uint32_t eventPort` (Mach send right in caller's task space via `0x2c17e04` -> `iokit_make_send_right(..., IKOT_IOKIT_OBJECT=0x26)`) + `+0x04` zero padding (`stp x8, x9, [x19]`)
    - `+0x08`: `uint64_t waitValue`
    - `+0x10`: `uint8_t isWrite` (`& 1`) + `+0x11..+0x13` zeroed

### 2.2 Exact `24B156` `QuartzCore` Call Graph (Why Flicker & Glitches Happen)

Scanning all `1,398` external stub calls from `QuartzCore` (`dyld_shared_cache_arm64e.01` -> branch stubs in `.02`, `0x188138000..0x1881511a0`) identified **exact** call sites for `IOSurfaceAppendTransaction`, `IOSurfaceQueryTransactionList`, and `IOSurfaceSignalEvent`:

1. **`CA::CASharedEvent::inc_signal_value(Usage, Access)` (`0x18436b5b0`)** -> `CASurfaceAppendSharedEvent` (`0x1844e5e78`) -> `_IOSurfaceAppendTransaction` (`trap[11]`).
2. **`-[CAMetalDrawable signalOnCommandQueue:]` (`0x184620ce4`)** -> `CASurfaceAppendSharedEvent` (`0x1844e5e78`) -> `_IOSurfaceAppendTransaction` (`trap[11]`).
3. **`CA::CASharedEvent::get_wait_value(Usage, Access)` (`0x1843569ec`)** -> `CASurfaceQuerySharedEvent` (`0x18444dfd8`) -> `_IOSurfaceQueryTransactionList` (`sel[58]`, `maxCount=0x1e`, `x2=0`, `x3=1`) -> `CA::CASharedEvent::update_from_iosurface_list(...)`.
4. **`CA::OGL::MetalContext::discover_shared_event(CA::Render::Surface*)` (`0x184496378`)** -> `CASurfaceQuerySharedEvent` (`0x18444dfd8`) -> `_IOSurfaceQueryTransactionList` (`sel[58]`). When empty, jumps straight to cleanup (`0x18449642c: b.eq loc_184496328`) with **no fallback**.
5. **`update_shared_event_value_wait(_CAMetalDrawablePrivate*)` (`0x1846209d4`)** -> `CASurfaceQuerySharedEvent` (`0x18444dfd8`) -> `_IOSurfaceQueryTransactionList` (`sel[58]`).
6. **`layer_private_present(_CAMetalLayerPrivate*, CAMetalDrawable*, ...)` (`0x18442c7f8`)** -> `_IOSurfaceSignalEvent` (`trap[10]`, `mode=0`).

Note: `data_1edeca686` checked inside `get_wait_value` (`0x1843569bc`) and `update_shared_event_value_wait` (`0x184620a20`) is initialized by `init_debug` (`0x1843db3f0`, `_ca_debug_options`) — it only gates `os_log` tracing, **not** a legacy-sync fallback.

**Failure mechanism:**
- On `22H390`, `IOSurfaceSharedEvent`, `IOSurfaceSharedEventListener`, `IOSurfaceSharedEventNotificationPort`, `IOSurfaceSharedEventReference`, and `IOFenceTransaction` already exist in `com.apple.iokit.IOSurface`, **but `IOSurfaceTransaction` (`IOSurfaceTransaction.cpp`) and `trap[10..12]` / `sel[57..59]` do not exist**.
- Every producer (`SpringBoard`, apps, `CAMetalDrawable`) drops its GPU fence attach (`trap[11]`) and present signal (`trap[10]`).
- Every consumer (`backboardd` `CA::OGL::MetalContext::discover_shared_event`, `CA::CASharedEvent::get_wait_value`, `update_shared_event_value_wait`) calls `sel[58]`, gets `kIOReturnBadArgument`/`kIOReturnUnsupported`, emits `<Fault>: IOSurfaceQueryTransactionList got non-success return from kernel` (`_IOSurfaceQueryTransactionList.cold.1` at `0x1c3513fa4`, ~39–60x/s), and composites/presents the `IOSurface` immediately **without waiting on the in-flight Metal command buffer**.
- During foreground-to-Recents dragging, `SpringBoard` and `backboardd` rapidly composite live animating `IOSurface`s every frame, producing continuous flicker until the animation stops rewriting surfaces. During app launch, unsynchronized initial surface presents produce small graphics glitches.

---

## 3. Secondary Audits (`IOMobileFramebuffer` & `IOGPUFamily`)

### 3.1 `IOMobileGraphicsFamily` & `AppleMobileDispH11P` vs `H12P`

- Exhaustive diff of all `59` `IOExternalMethodDispatch` entries (`22H390` stride `24` @ `0xd7e820` vs `24B156` stride `40` `IOExternalMethodDispatch2022` @ `0x102b460`): **only `sel[5]` (`s_swap_end`: `0x514 -> 0x6e0`) differs**.
- `24B156` `_kern_SwapSetEventWait` (`fb+0x68/0x2c0`), `_kern_SwapSetEventSignal` (`fb+0x90/0x2d4`), and `_iomfb_SwapSetTimestamps` (`fb+0x28/0x38/0x48`) all lie below `0x352` (copied verbatim by `KernelHybridIOMFBResolver`).
- `22H390` `IOMobileGraphicsFamily::swap_submit` (`0x2b86e60`) reads `0x336, 0x337, 0x338, 0x34d, 0x34e, 0x34f, 0x351, 0x50c`. `24B156` `swap_submit` (`0x2a806e8`) reads `0x336, 0x337, 0x338, 0x33d, 0x34d, 0x34e, 0x34f, 0x351, 0x52e, 0x544`.
- Verified `AppleMobileDispH11P` (`0x217381c..0x217382c`, `0x2173ee0`, `0x2174418`, `0x2174544`) and `AppleMobileDispH12P` (`0x1f25074..0x1f25094`): `+0x352` is **driver-internal**, derived from `+0x351` (`bit 7` of `SwapSetLayer` flags), **not** a userland input offset shift.
- **Separate P1 note (unverified visual impact):** `24B156` `_kern_SwapSetLayer` writes `bit 8` to `fb+0x36b` (`s+0x353`), `_kern_SwapSetParams` writes `s+0x38e..0x39d`, and `_kern_SwapSetBrightness`/`DisplayEdr`/`DisplayEdrHeadroom`/`AmbientLux`/`Blit`/`ResTransitionStrength`/`CEStrength`/`GCPStrength`/`IndicatorBrightness`/`UserLuminanceAdjustment` write `[0x354..0x456]`. `KernelHybridIOMFBResolver` currently zeroes `[0x352..0x513]` except `0x3f0` and `0x50c..0x50f`. That should be audited separately for brightness/EDR/blit parity once `IOSurfaceTransaction` is fixed.

### 3.2 `IOGPUFamily` (`s_submit_command_buffers` & `trap[0]`)

- `22H390` `IOGPUDeviceUserClient` `sel[0..55]` vs `24B156` `sel[0..55]`: `24B156` `sel[55]` (`0x2943904`) is a dummy unsupported stub; `sel[0..54]` are already mapped by `KernelHybridIOGPUResolver`.
- `24B156` `s_submit_command_buffers` (`0x29421d4` -> `0x29710e8`) stores `*(uint32_t *)[queue + 0x520]` (`0` on normal submit, `4` when flag `[queue + 0x43a]` is set) to `args->scalarOutput[0]`. `24B156` `trap[0]` (`0x2943920`) copies the same 4-byte status out. Zeroing `scalarOutput[0]` in `KernelHybridIOGPUResolver` matches normal submits (`0`).

---

## 4. Proposed Long-Term Architectural Fix

Implement a clean, semantic kernel resolver **`KernelHybridIOSurfaceTransactionResolver`** (`kernel-hybrid-iosurface-transaction`) targeting `22H390` `com.apple.iokit.IOSurface` (zero hardcoded runtime offsets; zero changes to non-hybrid `boot-sep`):

1. **Extend `IOSurfaceRootUserClient` dispatch & trap bounds cleanly (preserving entitled vs restricted parity):**
   - Point `externalMethod` (`mov w4, #0x39` -> `#0x3c`) to extended copies of the `primary` and `restricted` `IOExternalMethodDispatch2022` tables (`60` entries: verbatim `0..56` + `57: s_append_transaction`, `58: s_query_transaction_list`, `59: s_prune_transaction_list`).
   - Point `getTargetAndTrapForIndex` (`cmp w2, #9` -> `#0xc`) to extended copies of the `entitled` and `restricted` `IOExternalTrap` tables (`13` entries: verbatim `0..9` + `10: trap_signal_event`, `11: trap_append_transaction`, `12: trap_prune_transaction_list`).
   - **Never** weaken `sel[27..28]` or any restricted entry; `KernelHybridIOSurfaceResolver` continues owning `sel[27..28]`.
2. **Back `IOSurfaceTransaction` with real kernel state (NOT a no-op stub):**
   - Because `22H390` `IOSurface` object size must not be expanded (avoiding `IOSurface` heap layout breakage), maintain a bounded, `IOLock`-synchronized hash/array table in kernel memory keyed by `surfaceID` (allocated lazily on first `append_transaction`), storing retained `IOSurfaceSharedEvent*` references + `uint64_t waitValue` + `uint8_t isWrite` (capped per surface, e.g., FIFO/replace-highest-per-`(event, isWrite)` matching `24B156` semantics up to `64` entries).
   - **Port conversion:** Reuse `22H390`'s own `IOSurfaceSharedEvent` metaclass, `lookupSurface` (`0x2cf23ec`-discovered semantically), `iokit_lookup_object_with_port_name`, and `iokit_make_send_right(..., IKOT_IOKIT_OBJECT)` (discovered semantically from `com.apple.kernel` / `IOSurface` imports — Phase 2 must confirm exact `22H390` signatures and reference-count rules!).
   - **`trap[10]` (`signal_event`):** Validate `surfaceID`, look up `IOSurfaceSharedEvent*` from caller task's port name, validate `mode == 0 || mode == 2`:
     - `mode == 2`: call `IOSurfaceSharedEvent::signal(value)` directly.
     - `mode == 0`: look up surface's `IOSurfaceSharedEvent` notification/signal path matching `24B156` `0x2bef84c` (Wait: verify `22H390` `0x2cf0938`/`0x2ceeabc` and `IOSurfaceSharedEvent::signal` semantics in Phase 2).
   - **`trap[11]` / `sel[57]` (`append_transaction`):** Validate `surfaceID`, look up & `OSDynamicCast` `IOSurfaceSharedEvent*`, retain it, insert/coalesce `(event, waitValue, isWrite)` under the table lock, release lookup ref on exit.
   - **`sel[58]` (`query_transaction_list`):** Validate `surfaceID`, `maxCount` (bounded, checking `umulh` overflow on `maxCount * 0x18`), filter entries by `(mode, includeWrites)` matching `24B156` `0x2bf9198..0x2bf91e0`, export send rights to the caller's task (`iokit_make_send_right`) into `{uint32_t port, uint32_t 0, uint64_t waitValue, uint8_t isWrite, uint8_t pad[7]}`, `copyout` to `userBuf`, write `{numWritten, totalMatching, totalAll}` to `scalarOut[0..2]`. Zero-fill on empty/missing entry and return `kIOReturnSuccess` (`0`).
   - **`trap[12]` / `sel[59]` (`prune_transaction_list`):** Under lock, remove entries whose event has already signaled `>= waitValue` (releasing their retained `IOSurfaceSharedEvent*` refs).
   - **Lifecycle safety (`IOSurface::free` hook):** Hook `IOSurface::free()` (or destroy path) to remove and release all retained `IOSurfaceSharedEvent*` entries for `surfaceID` before the surface ID can be recycled — prevents both memory leaks and stale-fence cross-surface contamination.
3. **Alternative if kernel cave budget is tight:** Check `com.apple.kernel.__TEXT_EXEC` padding cave headroom against all sibling hybrid resolvers first (current caves reserve head slack `64..2048` and tail `1024`). Place the C-ABI-clean code in a dedicated verified cave (or `IOSurface` `__TEXT_EXEC` if sufficient zero padding exists), with fail-closed tests for disjointness against all active hybrid resolvers.
4. **Files to create/touch (Phase 2, after `@coordinator` approval):**
   - **New:** `Sources/Liter8Core/Resolvers/Kernel/KernelHybridIOSurfaceTransactionResolver.swift`
   - **New:** `Tests/Liter8CoreTests/Resolvers/Kernel/KernelHybridIOSurfaceTransactionResolverTests.swift`
   - **Shared wiring (coordinator or assigned owner):**
     - `Sources/Liter8Core/Resolvers/Kernel/KernelPlanResolvers.swift`
     - `Sources/Liter8CLI/Support.swift`
     - `Sources/Liter8CLI/PatchCommands.swift`
     - `Tests/Liter8CoreTests/Resolvers/ReleaseFixtureTests.swift`
   - **Optional P2 follow-up (separate task):** regenerate/ship an A12 (`g11p`) slice for `QuartzCore.framework/default.metallib` if shader compile stalls persist after `IOSurfaceTransaction` lands.

**Note on `DYLD_INTERPOSE`:** Rejected — `QuartzCore` calls `IOSurface` via direct DSC intra-cache stubs (`0x188150500`, `0x188150710`, `0x18442c7f8`), and transaction state must cross process boundaries (`SpringBoard`/app <-> `backboardd`). A kernel implementation matching `24B156` semantics is the only proper long-term fix.

---

## 5. Cross-Dependencies & Unrelated Live Crashes Observed

- **`thumbnails-iosurface-img`:**
  - Shares `com.apple.iokit.IOSurface` with `KernelHybridIOSurfaceResolver` (`sel[27..28]`, `85` records) and `KernelHybridIOSurfaceSharedResolver` (`IOSurfaceShared` `+0x30 -> +0x34`, `76` records). Our proposed `KernelHybridIOSurfaceTransactionResolver` must be strictly byte-disjoint from both (no edits to `sel[27..28]` or `IOSurfaceShared`).
  - Live `Photos-2026-12-19-173923.ips` crashed with `SIGABRT` in `MTLReportFailure` <- `-[IOGPUMetalTexture initWithDevice:descriptor:iosurface:plane:field:args:argsSize:]` (`IOGPU +0x8454`) <- `AGXMetalA12 +0x40e46c` <- `CVMTLTextureCreate`. Flagged for `thumbnails-iosurface-img` (likely `AGXMetalA12` iOS 18 -> `IOGPU` iOS 27 texture-init mismatch).
- **`maps-weather-findmy`:**
  - `Find My` / `Weather` / `Maps` use `CAMetalLayer` / `MetalDrawable`, which hit `trap[10]` (`layer_private_present`), `trap[11]` (`signalOnCommandQueue:`), and `sel[58]` (`update_shared_event_value_wait`). Fixing `IOSurfaceTransaction` + `IOSurfaceSignalEvent` fixes their drawable fence sync too.
  - Separate live aborts observed (not caused by `IOSurfaceTransaction`): `com.apple.MapKit.SnapshotService-2026-12-19-180003.ips` (`ggl::MetalResourceManager::newTexture`) and `PosterBoard-2026-12-19-180215.ips` / `180238.ips` (`MTLReportFailure` <- `MPSImage +0x2978/+0x29b4` <- `CIAreaAverageProcessor`).

---

## 6. Discriminating Verification Plan (Phase 2)

1. **Host/unit tests:** Synthetic `MH_FILESET` + chained-fixup tests for extended dispatch (`60` entries) and trap (`13` entries) tables, overflow/bounds checks, `IOSurface::free` cleanup, idempotency, negative guards, and exact `22H390` kernelcache byte-disjointness against all sibling hybrid resolvers.
2. **Hardware proof (after rebuild & boot):**
   - Probe `IOSurfaceAppendTransaction` (`trap[11]`), `IOSurfaceQueryTransactionList` (`sel[58]`), `IOSurfacePruneTransactionList` (`trap[12]`), and `IOSurfaceSignalEvent` (`trap[10]`): all return `kIOReturnSuccess` (`0`), appended `(eventPort, waitValue, isWrite)` round-trips accurately across two processes with a valid Mach send right, `prune` drops signaled entries, and `IOSurface` release frees entries without leaking.
   - `idevicesyslog` during active UI dragging shows **0** `IOSurfaceQueryTransactionList got non-success return from kernel` faults (down from `580/15s`).
   - Visual check: drag an app from foreground to Recents repeatedly (no flicker during animation) and launch apps (no launch glitches).
