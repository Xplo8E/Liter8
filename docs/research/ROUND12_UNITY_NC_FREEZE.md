# Round 12: Unity game frame freezes after pulling Notification Center

**Date:** 2026-12-23
**Target:** iPhone XS Max (`iPhone11,6`, `d331pap`, A12 `T8020`), iOS 27.2.1 (`24B156`) userland on `22H390` (`xnu-11417.140.69.706.66~1`, `Darwin 24.6.0`) hybrid kernel, RootHide (`<jbroot>`), booted with repo `fa64ed6` artifacts (Round 11 payloads).
**Scope:** read-only live-device and host static research. No repo source edited, no device mutation, no reboot, no daemon restart. Only writes: this report and `/tmp/r12logs/*` host scratch.
**Status:** **ISSUES** - no crash, no GPU restart, and no live reproduction was available. The freeze is isolated to the **Metal drawable / `IOSurface` fence / compositor presentation path after occlusion**; two concrete hybrid defects remain (unfixed QuartzCore A12 `default.metallib`; bounded `IOSurface` transaction emulation that can evict pending fences), plus the zeroed IOMFB `SwapEnd` upper fields. Exact discriminator is proposed below; the final bit needs one operator reproduction with the given log filter.

---

## 1. Verdict table

| # | Finding | Severity | State |
| --- | --- | --- | --- |
| 1 | Freeze is **not** a crash, jetsam kill, or GPU restart. No `kgvn`/Unity crash report exists; AGX `recoveryCount=0`, `lastRecoveryTime=0`, no `AGXRestartReport`/`IOAccelGPURestartReport` in the live ioreg. | - | **root-caused / ruled out** |
| 2 | The game is **Unity 6.0 (`UnityFramework` 6.0)** with a legacy `UIApplication` lifecycle (`UIApplicationSceneManifest` absent) and `UIRequiresFullScreen`, `CADisableMinimumFrameDuration`. Touches working while the frame is stale implies Unity's player loop is still running (`UnityPause` on resign-active stops input processing too), so the frame is lost in **presentation/compositing**, not in Unity pausing. | High (diagnostic) | **narrowed** |
| 3 | **QuartzCore `default.metallib` on the device is the 24B156 (G13/G14) archive on an A12**, and pulling the NC grabber triggers backboardd to fail 8 render-pipeline archive lookups at the exact gesture (`TcimA3S1Xhfcu_Isup`, `TcmaA3LlnXhfcx`, `TcimA2Xhfcx_Isup`, ...). In the 1.74M-line capture every miss is followed by a successful `MTLCompilerService` JIT compile (`194` successes, `0` failures), so this is proven as a cold-path defect/latency, **not proven** as the persistent freeze cause. | High for the unfixed defect; freeze link unverified | **root-caused defect; freeze link narrowed** |
| 4 | **`KernelHybridIOSurfaceTransactionResolver` can evict pending (unsignaled) transactions** under its 32-per-surface / 384-global transaction pool (`a_try_evict`), and its `query` returns at most `min(maxCount, 32)`. If an occlusion freeze is triggered by a `CAMetalLayer` drawable fence being dropped/un-signaled, this is the owning emulation. | High if fences are lost; not observed live | **narrowed** |
| 5 | **`KernelHybridIOMFBResolver` + `l8hybrid27.c` zero `SwapEnd` bytes `[0x352..0x513]`** every frame except `0x3f0` and `0x50c..0x50f` (brightness/EDR/blit/params parity gap). The fields the 22H390 kernel `swap_submit` reads are copied, so basic swap is intact; no swap/display error was logged in the captures. | Medium | **narrowed (static parity gap, visual effect unverified)** |
| 6 | `SpringBoard` scene deactivation/activation not delivered or app stuck `foregroundInactive`. | Low | **ruled out by symptom** (buttons respond) unless only rendering is suppressed by native code; unverified on device |
| 7 | ProMotion/frame pacing. Display refresh is fixed 60 Hz (`displayMinRefreshInterval == displayMaxRefreshInterval == 71590662`). | - | **ruled out** |
| 8 | Live device at snapshot: `kgvn` pid `4199` is an `ActivePrewarm` placeholder (`phys_footprint` ~1.7 MB, no `AGXDeviceUserClient`), screen/compositor idle (backboardd `lastSubmittedTime` ~09:57:35, `PerformanceStatistics` utilization all 0). No live frozen frame was observable. | - | **unverified (needs reproduction)** |

---

## 2. Evidence

Evidence labels: **[HW]** live device read, **[LOG]** log/crash text, **[STATIC]** binary/source reading, **[INFER]** reasoning from the above.

### 2.1 No crash, no jetsam, no GPU restart

[HW] CrashReporter directory (`/rootfs/private/var/mobile/Library/Logs/CrashReporter/`) has no `kgvn`/`Unity`/garena report on any boot; the only Unity-related app crash there is `Runner-2026-12-21-212734.ips` (Flutter `Runner.app`, separate app). Latest `SpringBoard`/`backboardd` reports are from 2026-12-21/22; none from the current 2026-12-23 09:36 boot (`chronod` only).

[HW] Live `ioreg -l -w0` (`/tmp/r12logs/r12_ioreg_full.txt`, captured 10:06) on `AGXAcceleratorG11P_B0`:

```text
"MetalPluginName" = "AGXMetalA12"
"GPUConfigurationVariable" = {"num_gps"=2,"gpu_gen"=11,"is_sksm"=0,"usc_gen"=2,"num_cores"=4,"num_mgpus"=1,"gpu_var"="P","num_frags"=4}
"PerformanceStatistics" = {"In use system memory (driver)"=0,"Alloc system memory"=262995968,
  "Tiler Utilization %"=0,"recoveryCount"=0,"lastRecoveryTime"=0,"Renderer Utilization %"=0,
  "TiledSceneBytes"=0,"Device Utilization %"=0,"SplitSceneCount"=0,"Allocated PB Size"=1572864,
  "In use system memory"=33095680}
```

[HW] No `AGXRestartReport`, `IOAccelGPURestartReport`, `AGXRestartCount`, or `IOAccelGPURestartCount` key exists in the full ioreg dump; the AGX `IOReportLegend` only declares the `"GPU Restart Count"` / `"Last GPU Restart"` channels. Conclusion: **no GPU restart/hang occurred on this boot** (ruled out as the report's cause, [INFER]).

[HW] Display: the H11P `IOMobileFramebuffer` node reports `"IOMFBDisplayRefresh" = {"displayRefreshStep"=0,"displayMaxRefreshInterval"=71590662,"displayMinRefreshInterval"=71590662,...}` -> fixed 60 Hz, no ProMotion variation on this A12 panel. Four `IOMobileFramebufferUserClient` instances exist, all `IOUserClientCreator = "pid 72, backboardd"` (the app has no direct framebuffer client, as expected).

### 2.2 The app and its lifecycle

[HW] Bundle `/var/containers/Bundle/Application/9B9CFDA4-E97F-47E2-A408-2E68F9454809/kgvn.app` (`Liên Quân Mobile`, `com.garena.game.kgvn`, v1.64.11810130), `Frameworks/UnityFramework.framework` is **UnityFramework 6.0** (Xcode 17C52 / SDK iOS 26.2, `MinimumOSVersion 13.0`), plus `PixUI_Unity.framework`.

[HW] Parsed `Info.plist`:

```text
CFBundleIdentifier = com.garena.game.kgvn
UIRequiresFullScreen = True
UIStatusBarHidden = True
CADisableMinimumFrameDuration = True
CADisableMinimumFrameDurationOnPhone = True
UIApplicationSceneManifest = None      # legacy UIApplication lifecycle
UISupportedInterfaceOrientations = [LandscapeRight, LandscapeLeft]
```

[HW] Live process state (from `launchctl print`, `ltop`, `ioreg`):

```text
user/501/UIKitApplication:com.garena.game.kgvn[2bcb][rb-legacy]
  state = running, pid = 4199, runs = 1, ActivePrewarm => 1, started suspended = 0
ltop -p 4199 1: phys_footprint 1721K ... phys_mem 5029K; cpu_time credits 787K
```

[HW] `kgvn` pid 4199 has **no** `AGXDeviceUserClient` in `ioreg` and one thread in `stackshot`; a full Unity game would hold a Metal device client and many threads. It is an `ActivePrewarm` placeholder (launched 09:43:38, never became the active game session at snapshot time). So the device is **not** currently showing the reported freeze; no in-place measurement of the frozen game was possible.

[HW] `stackshot -p 4199` (and full `stackshot -L -I`) produced a single user frame `0x23f2b8cd4` identical across unrelated threads/processes (it unslides into `HealthDomains`, not the caller). User stack addresses from `stackshot` in this environment are **not usable** for this investigation; the kcdata parser at `/tmp/r12logs/kc.py` reads them but they are not real per-thread frames.

### 2.3 What happens at the NC pull gesture

[LOG] The Round 10 capture `/private/tmp/r10_full.log` (1,741,013 lines, 21:50-23:25 on 21 Dec, same hybrid userland/kernel) contains the Notification Center / Control Center pull gesture and its exact render effect. `SBGrabberTongue _handlePullGesture:` (SpringBoard) at 21:53:52-55 is immediately followed in `backboardd` by:

```text
21:53:55 SpringBoard[4039]: -[SBGrabberTongue _handlePullGesture:] with state: _inPullGesture:YES _inShowTongueGesture:NO ...
21:53:55 backboardd[72]: Metal failed to load render pipeline
  pipeline=Pw30rBsovXmw_TcimA3S1Xhfcu_Isup sdk=24B107
  Unable to find function "TcimA3S1Xhfcu_Isup" (render pipeline) in binary archives.
  Expected <MTLBinaryKey: 0xab6039df0> Key:
  9B755D92F740F1DA8DE73A435210258D65765638D0535E30748227A868068AF3 Function hash
  0000000000000000000000000000000000000000000000000000000000000000 air-nt
  B02BC1759F8CD584131EE78F23F0EAB993289AC97EA381D98F72DA192C8C63D5 air-nt plugin
  FF6D0C8436AD62F5D7887176BCA301E6A5F9276248E60BC894AE6821A5512DA1 metal framework
21:53:55 MTLCompilerService[175]: Compilation BEGIN (ParentProcessName=backboardd_72) Build request: MTLBuildFunctions - pipeline
21:53:55 MTLCompilerService[175]: Compilation SUCCESS (ParentProcessName=backboardd_72)... Time 5.943666 ms
```

Counts over the entire 95-minute capture:

- `30` `Unable to find function "<name>" (render pipeline) in binary archives` lines, all emitted by `backboardd` (`sdk=24B107`).
- `8` of them are within the 21:53:52-55 `SBGrabberTongue` pull gesture burst (`TcimA3S1Xhfcu_Isup` x4, `TcmaA3LlnXhfcx` x2, `TcimA2Xhfcx_Isup` x2). Names seen in the whole capture include `TcimA3S1Xhfcu_Isup`, `TcimA2S1Xhfcu_Isup`, `TimgA3S1Xhfcu_Isrc`, `TcmaA3LlnXhfcx`, `TcimA2Xhfcx_Isup`, `TimgA2Xhfcx_Ired`, `TimgA3S1Xhfcu_Ialp`, `TimgA3Xhfcx_Ired`, `TdkfBvcmA2Xhfcx_Iscd`, `TimgA3Xhfcx_IsrcCcl`, `TimgA2Xhfcx_Isup`, `TcimA2Xhfcxn_Ialp`, `attachment_clear_frag_lph`.
- `194` `Compilation SUCCESS` and `0` `Compilation FAIL` lines for `backboardd_72` (each miss triggers a 4.6-13.9 ms JIT compile that succeeds).

[INFER] The goto here is that the pull-down gesture immediately exercises CoreAnimation render pipelines that are absent from A12's view of the installed `QuartzCore` archive. On this hybrid it only costs a few ms per pipeline (successful JIT fallback), so the reproducible *persistent* freeze must be a later step in the same presentation chain, not the miss itself - unless a specific pipeline's compile returns nil in the freeze path (not seen in any captured log; unverified).

[LOG] `r10_full.log` also shows the previous `kgvn` (pid 4984) was killed by memorystatus idle-exit at 21:53:54 (`long-idle-exit 0 997s`) before the NC pull, i.e. it was not attached to that NC gesture. No log on any captured boot contains a frozen Unity session; the current 09:36 boot's unified archive is redacted (`<compose failure>` / `<private>`) and has no kgvn activity beyond the 09:43 launch.

### 2.4 Installed stack versions and the known gaps

[HW] device `/rootfs` bundles (Info.plist strings):

| Bundle | Version | Build |
| --- | --- | --- |
| `Metal.framework` | 383.1.2 | `24B104` (Xcode 23A344) |
| `QuartzCore.framework` | 1223.10.19 | `24B107` |
| `MTLCompiler.framework` | 383.1.2 | `24B104` |
| `AGXMetalA12.bundle` | 328.5 | `22H368`, Xcode 16.3 (donor from 22H390) |

[HW]/[STATIC] `QuartzCore.framework/default.metallib` checksums (Round 11, re-verified this session):

```text
device (/rootfs/.../QuartzCore.framework/default.metallib): 2373265213 8682464  (24B156, G13/G14 entries)
22H390 donor (/tmp/l9/os22/.../default.metallib):          805635043  6370896  (A12 entries)
```

`scripts/hybrid_rootfs.py` has no QuartzCore/default.metallib transplant: its GPU scan is `AGX_BUNDLE_PATTERNS = ("AGXMetalG11*.bundle", "AGXMetalA12*.bundle")` plus `MTL_COMPILER_RELPATH` (`scripts/hybrid_rootfs.py:84-87`, `_scan_agx_bundles` :1436, `_scan_mtl_compiler_delta` :1507). So the **A12 slice gap is still unfixed (K-4 in the Round 8 gap map)**.

[STATIC] `KernelHybridIOSurfaceTransactionResolver` (`Sources/Liter8Core/Resolvers/Kernel/KernelHybridIOSurfaceTransactionResolver.swift`) is the only implementation of the `24B156` IOSurface fence API (`sel[57..59]`, `trap[10..12]`) on `22H390`; the current `work-d331pap-hybrid27/patch-records/boot-kernel.json` carries `678` `kernel.hybrid-iosurface-transaction.*` records. Its design constraints:

- fixed pool `poolCapacity = 384`, `maxPerSurface = 32` nodes (`:86-88`), `nodeByteSize = 24`;
- append (`:2009-2105`) coalesces by `(surfaceID, isWrite, eventRef)` and replaces `waitValue = max(old, new)`; if the surface is full or the pool has no free slot it runs a **wildcard prune of signaled entries across all surfaces**, and if it still has no room it **evicts the first slot owned by that surface up to `numPruned < maxPerSurface`**, i.e. it can evict an entry that is *not* signaled; if it cannot reclaim it returns `0x02be` (`kIOReturnNoResources`);
- query (`:2195-2276`) caps returned entries at `min(maxCount, 32)` and copies out `24`-byte `{eventPort, 0, waitValue, isWrite, 0..}` records;
- signaling is checked with `getSignaledValue() >= waitValue` (skips already-signaled entries on append; prune only removes signaled entries).

[STATIC] `KernelHybridIOMFBResolver` (`Sources/Liter8Core/Resolvers/Kernel/KernelHybridIOMFBResolver.swift:294-330`) intercepts the `0x6e0`-byte `24B156` `IOMobileFramebuffer::SwapEnd` at `s_swap_end` and, in place, zeroes `[0x352..0x514)` then copies `src[0x3f2] -> dst[0x3f0]` (gain-map flag) and `src[0x52e..0x531] -> dst[0x50c..0x50f]` (layer flags). The 22H390 `s_swap_end`/`swap_submit` read fields `< 0x352` plus `0x3f0` and `0x50c`, so the swap still executes; the zeroed upper range (brightness / EDR / blit / params written by `24B156` `_kern_SwapSet*`) is a parity gap (Round 6 §3.1), not a swap break.

[STATIC] `KernelHybridIOGPUResolver` comment/implementation: `24B156` `IOGPUDeviceUserClient` selector numbers are remapped `-1` for `sel >= 6` (`24B156` removed 22H390's `sel=6`); `22H390` has 56 entries (`0..55`), `24B156` `IOGPU.framework` uses `0..54`. Round 9 documented the further `24B156` IOGPUFamily additions absent on `22H390` (`IOGPUVirtualMemory`, `IOGPUResource::setPurgeable`, mapping commands, `schedule_shared_event`/`signalSharedEvent`/`waitSharedEvent`, `t_signal_shared_event`/`t_wait_shared_event`/`t_signal_mtl_event`/`t_wait_mtl_event`); no resolver covers them. Whether any selector beyond `54` (or a trap) is reached by `24B156` `IOGPU.framework`/`AGXMetalA12` during occlusion is **unverified**.

### 2.5 Live state check (no reproduction available)

[HW] At 10:06-10:14 the device had:
- `kgvn` pid `4199` only as an `ActivePrewarm` process (~1.7 MiB footprint, no GPU client);
- `backboardd` `AppUsage` `lastSubmittedTime` `1241719736791` (~1241.7 s after the 09:36:53 boot, i.e. 09:57:35) and SpringBoard `1241826480208` (~09:57:34); GPU utilization 0; screen/compositor idle;
- `AGXAcceleratorG11P_B0` `recoveryCount=0`, `lastRecoveryTime=0`.

So no frozen frame or stalled GPU client could be sampled; conclusions about the frozen state rely on the reproduced logs above and static code.

---

## 3. Root-cause analysis

### 3.1 Leading mechanism (narrowed)

1. The game is a full-screen Metal (Unity 6) app with no scene manifest. Pulling Notification Center down sends `applicationWillResignActive` (system overlay) and UIKit suspends the app's `CADisplayLink`/drawable acquisition; dismissing it sends `applicationDidBecomeActive`.
2. Touches still trigger the game's buttons, so Unity's player loop (including script/input processing) is alive. That means the app is **not** `UnityPause`d; either (a) Unity renders and submits GPU work but those frames never reach the display, or (b) Unity's render thread is blocked in `CAMetalLayer nextDrawable` / a shared-event wait, while the main/UI thread keeps handling input.
3. The only hybrid-specific machinery on that path is the **`IOSurface` transaction/fence emulation in `KernelHybridIOSurfaceTransactionResolver`** (24B156 `QuartzCore` `CA::CASharedEvent` / `CAMetalDrawable` / `CA::OGL::MetalContext::discover_shared_event` / `layer_private_present` calls `trap[10]` `_IOSurfaceClientSignalEvent`, `trap[11]` append, `sel[58]` query, `trap[12]` prune; Round 6 §2.2) and the **display present path** (`IOMobileFramebuffer::SwapEnd` 0x6e0 -> 0x514, plus backboardd's QuartzCore pipelines).
4. A pending (unsignaled) `IOSurfaceTransaction` dropped by the emulator's bounded pool/eviction (`maxPerSurface=32`, `poolCapacity=384`, `a_try_evict` does not check signaled state) would make the compositor's or `CAMetalLayer`'s fence wait never complete or never see the drawable, freezing the last presented frame while Unity's main thread still processes touches. This matches the symptom exactly and is the **highest-probability root cause in the code base today**.
5. The missing A12 QuartzCore `default.metallib` (`K-4`) is a separate, proven defect that is *directly* triggered by the NC pull gesture (`8` backboardd misses inside the gesture). In every captured instance the AIR fallback compile succeeded, so it currently explains a latency hitch rather than a persistent freeze; it cannot be fully excluded until the freeze capture shows whether the `backboardd` pipeline build returns nil in that instance.

### 3.2 Alternatives ruled out or low

- **GPU restart/hang:** `recoveryCount=0`, no report keys → ruled out.
- **Unity crash / jetsam:** no crash report; current kgvn was only an ActivePrewarm placeholder (not killed by the freeze); previous kgvn long-idle kill happened before the NC pull.
- **ProMotion / variable refresh pacing:** fixed 60 Hz (`min == max == 71590662`).
- **SpringBoard scene event not delivered (app stuck inactive):** contradicted by responsive touches; a capture of `applicationDidBecomeActive` via `l8oslog` would still rule it in/out, but lower probability.
- **IOMFB SwapEnd zeroed upper fields:** swap executes; no IOMFB/display error logged; low probability for a persistent freeze, though a full parity fix is a P2 follow-up.

---

## 4. Proposed smallest correct fixes (owning layer)

### Fix A (highest-value, kernel emulation): never drop a pending `IOSurfaceTransaction`

- **File/function:** `Sources/Liter8Core/Resolvers/Kernel/KernelHybridIOSurfaceTransactionResolver.swift`, the `append_transaction` slow path (`a_try_evict` block, around `:2080-2110`) and its per-surface limit.
- **What changes:** make eviction only reclaim entries that are already signaled (`getSignaledValue() >= waitValue`); never evict an unsignaled pending fence. When no signaled entry can be reclaimed and the pool/surface cap is hit, keep the existing `kIOReturnNoResources` return instead of replacing a pending entry. Keep `maxPerSurface`/`poolCapacity` as back-pressure, and ensure `sel[58]` prune-by-flag and `trap[12]` prune only remove signaled entries (they already check signaled; the append eviction does not).
- **Why semantic, not a fixed offset:** it is a state-machine rule keyed on per-entry `IOSurfaceSharedEvent` signaled value vs `waitValue` stored in the kernel pool; no build offsets, symbols, or instruction immediates. The resolver already discovers the IOSurface dispatch/trap tables and `IOSurfaceSharedEvent::getSignaledValue` semantically.
- **Regression risk:** low; entries that are never signaled could hold pool slots (bounded 384), so under an event leak `append` may return `kIOReturnNoResources` (which 24B156 `_IOSurfaceClientAppendTransaction` handles as a return code; the sender falls back to non-fenced presentation). Must verify no `append` failure storms and no `IOSurface` leak on surface free (existing `IOSurface::free` cleanup hook drains by surface ID).
- **Discriminating test:** see §5. Confirmed if, during a frozen session, `backboardd`/`kgvn` logs show `IOSurfaceQueryTransactionList` errors or no pending `signal_event`; and after the fix a clean rebuild/reboot of `boot-hybrid-sep`, the NC gesture no longer freezes.

### Fix B (K-4, userland overlay): transplant the 22H390 A12 `QuartzCore` metallib

- **File/function:** `scripts/hybrid_rootfs.py`, new scan alongside `_scan_mtl_compiler_delta()` (`:1507`), using the same boot-cryptex source and manifest pattern.
- **What changes:** transplant `System/Library/Frameworks/QuartzCore.framework/{default.metallib,default.pipelinelib/*}` from the `22H390` boot cryptex into the userland overlay when the current userland copy is not the A12 build (e.g., when its `default.metallib` cksum is the 24B156 size `8682464` while the target is `gpu_gen=11` / `AGXAcceleratorG11P`), category `framework_metallib`, include `_CodeSignature/CodeResources` or re-seal as the existing donor-copy mechanism does. Also assert readback: target copy cksum equals the donor (or the function table contains `A2` entries), and fail closed when the target is A12 and the copy is still the 24B156 one. Verify the AGX/Metal version pairing separately: `AGXMetalA12` 328.5 (22H390) with `Metal`/`MTLCompiler` 383.1.2 (24B156) is the current skew; Round 11 recommends keeping the same-build pair.
- **Why semantic:** the selected file is identified by build/GPU-generation (donor tree + `gpu_gen=11` + Info.plist/function-table family), not by any binary offset; the existing `_scan_mtl_compiler_delta` pattern is reused.
- **Regression risk:** `24B156` `Metal.framework` may reject or mis-key the 22H390 archive (arch header 8 vs 9); if so, the correct pairing is `22H390` `QuartzCore` *and* a compatible `MTLCompiler`/`Metal` set, not a single-file swap. The transplanted archive was not boot-tested.
- **Discriminating test:** after deploying only this change, the NC pull should no longer log `Unable to find function "TcimA3S1Xhfcu_Isup" ... in binary archives` from `backboardd`; count over 30 s capture (before: 8 per pull). This fixes the latency/hitch, and we still need Fix A if the freeze persists.

### Fix C (P2 parity, kernel IOMFB): extend the SwapEnd translation

- **File/function:** `KernelHybridIOMFBResolver.swift` `buildShim()` (`:294-330`) and `device/hybrid27fix/l8hybrid27.c` `l8hybrid27_...` SwapEnd translation.
- **What changes:** copy the `24B156` SwapEnd fields that the 22H390 `AppleMobileDispH11P` computes from (at minimum the `[0x352..0x39d]` blit/brightness/EDR/params block and any new flags), mapping known field shifts; leave unknown ranges zeroed only with a documented reason. This is audit-level; Round 6 §3.1 verified the driver reads only `<0x352`, `0x3f0`, `0x50c..0x50f` for swap submission, so this is not expected to cause the freeze.
- **Regression risk:** medium (display timing/brightness fields); not the first fix to try.

### Not recommended

- Disabling Unity pause-on-focus or `CADisableMinimumFrameDuration` (not the cause; the app already sets the key).
- Weakening any `IOGPU`/`IOSurface` guard or bypassing `IOSurfaceTransaction` (would mask the dropped-fence bug and re-introduce Recents flicker).
- Touching `backboardd`/`SpringBoard` binaries or daemons (not proven defective, and restarting them is out of bounds for this slice).

---

## 5. Smallest discriminating on-device test (operator, read-only)

Start the capture **before** reproducing; use a live stream on the host and grep on the host (avoid device writes). Keep it running through pull-down + pull-up until the freeze is visible, then tap a working-but-invisible button for ~3 s and stop.

```sh
cd /Users/tretrauit/Documents/code/Liter8
# terminal 1: full live log, host-side filter
./tools/sshdev "l8oslog --debug 2>&1" \
  | grep -aE 'kgvn|SpringBoard|backboardd|MTLCompilerService|IOSurface|IOMFB|AGX' \
  > /tmp/r12_unity_nc.log
```

Leave it running, then on the phone: play the Unity game → pull Notification Center down and up → observe freeze → tap a button that responds.

Then check:

```sh
grep -aE 'Unable to find function|Metal failed to load render pipeline|Compilation (SUCCESS|FAIL)|IOSurfaceQueryTransactionList|IOSurface|swap|SBGrabberTongue|kgvn|scene|Resign|Become|activate' /tmp/r12_unity_nc.log
```

The frozen state discriminator (tells app-render from compositor/present):

```sh
# twice, ~2 s apart, while frozen
./tools/sshdev 'ioreg -l -w0 -c AGXAccelerator | grep -A8 -B1 "kgvn" | head -60'
./tools/sshdev 'ioreg -l -w0 -c AGXAccelerator | grep -E "PerformanceStatistics|recoveryCount|lastRecoveryTime"'
# and one kernel ring snapshot for IOMFB/AGX errors
./tools/sshdev 'dmesg 2>/dev/null | tail -40'
```

Outcomes:

- `kgvn`'s `AGXDeviceUserClient` `AppUsage.lastSubmittedTime` **advances** while the screen is frozen → Unity is still rendering/submitting; the bug is in presentation/compositing (check backboardd `Unable to find function`/`Compilation FAIL`, `IOSurfaceQueryTransactionList` faults, `AppUsage` for backboardd, and whether `swap_end` is reached).
- `lastSubmittedTime` **does not advance** (or no client) while touches respond → Unity's render thread is blocked before submit (`CAMetalLayer nextDrawable` / shared-event wait); the `IOSurface` transaction emulation (Fix A) is the prime suspect.
- `backboardd` logs `Compilation FAIL` or a nil pipeline at the freeze instant → Fix B (A12 metallib) becomes primary.
- Freeze also reproduces in a **non-Unity** app (Settings/Photos) under NC pull → compositor/display-wide fault (Fix A / IOMFB), not app-specific.

Optional one-shot probe of the running app's thread stack (note: `stackshot` user stacks were unusable this session):

```sh
./tools/sshdev 'stackshot -p $(pgrep -x kgvn) /tmp/kgvn.kcdata; base64 /tmp/kgvn.kcdata' | ...
```

---

## 6. What could not be verified

| Item | Why | Smallest test |
| --- | --- | --- |
| Whether the freeze currently happens on this boot | Phone idle; `kgvn` pid 4199 was only an `ActivePrewarm` placeholder, no GPU client; no live frozen frame | §5 reproduction with log running |
| Whether the `IOSurface` transaction emulation ever drops a pending fence during occlusion | No live capture of the frozen session; kernel emulator behavior under >32 entries/surface or pool pressure not measured | kernel-side counters or §5 capture (`IOSurfaceQueryTransactionList` faults, `trap[10..12]` activity) + trace of `a_try_evict` |
| Whether the 22H390 QuartzCore `default.metallib` is accepted by the 24B156 `Metal.framework` | Not testable without deploying/rebooting (out of scope) | Deploy Fix B overlay and check `Unable to find function` count / `default.pipelinelib` content |
| Whether `24B156` `IOGPU.framework` reaches selectors >54 / traps absent on 22H390 during occlusion | Static selector count from resolver, live usage not traced | `l8oslog` capture at freeze or kernel IOGPU log |
| IOMFB `SwapEnd` zeroed upper fields' visual effect | Only swap-submit reads verified (Round 6); no display error captured | Fix C + brightness/EDR visual test |
| `backboardd` pipeline compile outcome at freeze instant | Captured misses all compiled successfully in other sessions | §5 grep for `Compilation FAIL` |

---

## 7. Status

**ISSUES** — proven defects: (1) QuartzCore `default.metallib` on the device is the 24B156 G13/G14 archive on A12 (no A12 slice, `hybrid_rootfs.py` has no QuartzCore transplant) and the NC pull gesture triggers 8 backboardd archive misses at that exact moment (all JIT-compile successfully on other sessions); (2) `KernelHybridIOSurfaceTransactionResolver` append path can evict an unsignaled pending transaction under its 32-per-surface/384-pool caps; (3) `KernelHybridIOMFBResolver`/`l8hybrid27.c` zero SwapEnd `[0x352..0x513]` except `0x3f0`/`0x50c..0x50f`. The persistent freeze itself is **narrowed**, not yet proven on a live frozen capture: GPU restart, crash/jetsam, ProMotion, and Unity-pause are ruled out; the remaining candidates are the `IOSurface` fence emulation (Fix A) and, secondarily, the A12 metallib gap (Fix B). Deterministic root-cause confirmation needs the §5 log capture during one reproduction.

---

## Round 12 implementation

**Fix A (kernel emulation, `Sources/Liter8Core/Resolvers/Kernel/KernelHybridIOSurfaceTransactionResolver.swift`):**
the `trap[11]` append slow path (`a_try_evict`) now checks the candidate entry with the
same predicate as `pruneUnderLock` (`getSignaledValue() >= waitValue`; a null `fEvent` is
reclaimable) before reusing its slot. An unsignaled pending fence is never evicted; when
no signaled entry can be reclaimed, append still returns `kIOReturnNoResources` (`0x02be`).
No offsets, anchors, or plan composition changed. Records: `678 -> 685` (`299` blockA
unchanged + blockB `376 -> 383` + `3` hooks); the composed `boot-hybrid-sep` plan grows
`2115 -> 2122` records. Exact 22H390 kernelcache resolution, all-word Capstone decode,
sibling disjointness, 24B156 fail-closed, and idempotent re-apply pass in the debug and
release kernelcache fixture test.

**Fix B (userland overlay, `scripts/hybrid_rootfs.py`):**
new `_scan_quartzcore_metallib_delta()` beside `_scan_mtl_compiler_delta()` parses the fat
metallib header (no offsets) and, for a boot donor carrying the A12 `g11p` `APPLEGPU` slice
(`cpusubtype 0x72`) plus its AIR slice, stages the 22H390
`QuartzCore.framework/default.metallib` (and any `default.pipelinelib` files that differ)
as category `framework_metallib` with a `frameworkMetallib` manifest section. A userland
copy that already has the `0x72` slice is left untouched; an A12 donor archive lacking the
`g11p` or AIR slice, a malformed fat container, or a staged file without `0x72` fails closed
(staging/verification still uses the existing SHA-256 readback; QuartzCore's
`CodeResources` has empty `files`/`files2` rules so no reseal is needed). Real read-only
tree check (`/tmp/l9/os22` vs `/tmp/r12logs/os24`) reports `a12_slice_missing_in_userland`,
boot `0x72`, userland `0xd2`, donor size `6370896`, SHA-256
`e55ea3087accf9b80ef1fe0ea9106d271744e71448b4ae4a310126da4f0ba72e`.

**Static compatibility check (22H390 archive on 24B156 Metal 383.1.2):** both archives use
the same `0xcafebabe` fat container and `MTLB` version `1.2`; 22H390 carries an AIR slice
(`air64_v18`, `air64_v16..v29` are all accepted/upgraded by 24B156 `Metal.framework`) and an
`APPLEGPU` slice with `cpusubtype 0x72` (g11p/A12), while 24B156 carries `0xd2` (g13/g14).
24B156 Metal selects the archive slice by GPU compatibility ("unable to find %s slice or a
compatible one in binary archive"), so the container format is accepted; the live
`AGXMetalA12` bundle is the 22H390 donor 328.5.

**Verified:** static + synthetic host tests (`Tests/hybrid-rootfs-tests.py`) + exact 22H390
kernelcache fixture (release) + Swift unit tests.
**Needs device:** clean install with the overlay and `boot-hybrid-sep`; after reboot pull
Notification Center while capturing `l8oslog -p backboardd` and confirm
`Unable to find function` / `Metal failed to load render pipeline` no longer appears for the
NC pipelines, and verify a Unity game + Photos avatar still render after pull-down/pull-up.
The 24B156 `Metal` 383.1.2 / 22H390 `AGXMetalA12` 328.5 version skew and the freeze itself
remain hardware-unverified until that run.

## Round 12 hardware result: Fix B reverted

Deployed on 2026-12-23 (SSHRD transplant of the 22H390 `default.metallib`, `e55ea308...`, over the 24B156 one). On the next boot `backboardd` aborted every ~20 s in `CA::OGL::MetalContext::create_fragment_shader` with `COREANIMATION` termination `Function glass_background_cr_lph was not found in the library` (spec `TgbgA3Xhf_Isrc_Isrc`). The 24B156 archive references `glass_background*` 175 times; the 22H390 archive has 0. [HW][LOG]

The static checks (fat container, MTLB version, AIR/APPLEGPU slices) were not enough: the replacement must also contain every function 24B156 QuartzCore can request. Commit 207848e is reverted, the device copy was restored from `/private/var/root/Library/Liter8/r12-sshrd-bak/default.metallib.24B156`. A future fix must keep the 24B156 archive and add A12-compiled functions only for names proven missing, verified by enumerating the function table of both archives.
