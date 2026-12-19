# Hybrid iOS 27.2.1 (`24B156`) on `22H390` A12 (`iPhone11,6` / `d331pap`) — Round 3 Track 2: `Settings -> General -> About` & `CommCenter` Deadlock

- **Date:** 2026-12-19
- **Track:** 2 (`settings-about-cc`)
- **Device observed:** Live booted `iPhone11,6` (`d331pap`), `22H390` kernel + `24B156` userland/Cryptex (read-only live inspection; no reboot, no wipe, no persistent device changes)
- **Symptom:** Opening `Settings -> General -> About` freezes `Preferences` permanently (also blocks `TrollStoreLite` and 8+ other system daemons).

## 1. Executive Summary

`Settings -> General -> About` does **not** hang in `MobileGestalt`, `lockdownd`, or a kernel `AppleBaseband` driver crash. It hangs on a synchronous XPC call to `com.apple.commcenter.xpc`, owned by `CommCenter[106]`, whose `TraceService` thread (`tid 2146`) is permanently deadlocked inside `AppleBasebandManager::perform` (`dispatch_group_wait(..., DISPATCH_TIME_FOREVER)`) waiting for a reply from `com.apple.basebandd.xpc` (`abm::server`).

**Root cause:** `abm::server` never started because iOS 27.2.1 (`24B156`) `/usr/lib/libTelephonyCapabilities.dylib` (`dyld_shared_cache_arm64e.19`) zeroed out the four dropped A12 iPhone `TelephonyProduct` entries (`0x4f` `d321`, `0x50` `d331`, `0x51` `d331p`, `0x54` `n841`) to `kNone (0)` inside `capabilities::ct::getBasebandBootStrategyForProduct(TelephonyProduct)`. Meanwhile, `24B156` still maps those products to `radio = 7 (ICE18)` and `vendor = 2 (libBasebandManagerICE.dylib)` in `libTelephonyUtilDynamic.dylib`, still ships `ICE18` support in `libBasebandManagerICE.dylib` (`AppleBasebandServices_Manager-1594`) and `libBBUpdaterDynamic.dylib`, and keeps all four `ICE18` iPad peers (`0x52`, `0x53`, `0x59`, `0x5a`) at `kAlwaysOn (1)`.

Because `getBasebandBootStrategy()` returned `0`, `CommCenter`'s `BasebandModeEvaluator` factory (`0x10153388c`) instantiated `BasebandModeEvaluatorNoBB`, logged `[ XX ] Baseband mode set to: kNoBaseband (was kTransitioning)` at `11:22:49.023745`, and never called `abm::InitServer` / `abm::StartServer`. Because `com.apple.CommCenter.plist` lists `com.apple.basebandd.xpc` under `MachServices`, `launchd` retained the port and queued requests indefinitely rather than returning `XPC_ERROR_CONNECTION_INVALID`.

**Semantic fix implemented (disjoint Track 2 files, not yet wired or device-booted):**
- `Sources/Liter8Core/Resolvers/Userland/DyldSharedCacheA12BasebandBootStrategyResolver.swift` (`dsc-a12-baseband-boot-strategy`)
- `Tests/Liter8CoreTests/Resolvers/Userland/DyldSharedCacheA12BasebandBootStrategyResolverTests.swift`

It locates `/usr/lib/libTelephonyCapabilities.dylib` inside `dyld_shared_cache_arm64e.19`, proves the `BasebandBootStrategy` enum mapping (`0=kNone`, `1=kAlwaysOn`, `2=kFlexible`) from `asString(BasebandBootStrategy)`, locates `getBasebandBootStrategyForProduct`'s table uniquely by instruction shape and contents, corroborates peer `ICE18`/`ICE19` entries, restores the 4 A12 iPhone `UInt32` table entries from `0` to `1` (`kAlwaysOn`), and updates the single affected 16 KiB `CS_CodeDirectory` SHA-256 page slot (`page-6145`, 5 records total). Zero executable instructions are modified, and `CommCenter` is not disabled.

## 2. Live Device Evidence (Exact Boot `11:22`)

### 2.1 `Preferences` Watchdogs (`Settings -> General -> About`)
`Preferences-2026-12-19-112839.ips` (pid 678, scene-update 10s watchdog) and `Preferences-2026-12-19-112354.ips` (pid 506, process-exit 5s watchdog) terminated with `0x8badf00d` (`2343432205`, namespace `<0xA>`) on the exact same main-thread stack (Track 3 `#16` confirmed `112436.ips` pid 547 and `112705.ips` pid 659 share the same `CommCenter[106]` wait):

```text
AboutSettings (D4601CBC-90A5-3987-9141-C0C4E404C537) +0x7b6c
 -> Preferences.framework +0x392ac -> +0x32cf4
 -> AboutSettings +0xa480 -> +0xc3f4 (imports _CTServerConnectionCopyFirmwareVersion)
 -> CoreTelephony +0x17aec (0x19ea5eaec, kRadioModuleFirmwareVersion / kRadioModuleValid)
 -> CoreTelephony +0x2dc4 -> +0x2f48
 -> libxpc.dylib +0x19ae0 (sync XPC reply wait on com.apple.commcenter.xpc)
 -> libdispatch.dylib +0x1dce8/+0x1d89c
 -> libsystem_kernel.dylib +0xcd4 (mach_msg2_trap)
```

Cooperative thread `TID 17340` in `Preferences` pid 678 was also blocked in `CoreTelephony +0x11dcc` (`kAirplaneMode`).

### 2.2 System-Wide Blast Radius
Live `spindump 106 1 -noSymbolicate` captured at `2026-12-19 11:36:40.355 +0700` (50 samples / 1.00s) showed **9+ threads across 8+ other processes** turnstile-blocked waiting on `CommCenter[106] thread 0x862 (tid 2146)`:
- `com.apple.MobileSoftwareUpdate.CleanupPreparePathService [531]`
- `itunescloudd [272]`
- `maild [367]`
- `safetyalertsd [100]`
- `siriactionsd [178]`
- `symptomsd-diag [268]`
- `TVWidgetExtension [558]`
- `UserEventAgent [32]` (2 threads)

Track 4 (`trollstore-roothide`, board `#11`/`#12`) independently confirmed `TrollStoreLite-2026-12-19-112537.ips` (pid 616) and `112623.ips` (pid 648) hit `0x8badf00d` 20s launch watchdogs blocked on the exact same `CommCenter[106] tid 2146` (`spinlock 0xcb0f2a974`) via `_main -> _chineseWifiFixup -> _CTServerConnectionSetCellularUsagePolicy`.

### 2.3 Exact Deadlock Stack Inside `CommCenter[106]` (`tid 2146`)
`tid 2146` (`TraceService` queue) kept identical CPU time (`usr=0.052566375`) across 5+ minutes (`last ran 803.375s ago` at `11:36:40`, i.e., wedged around `11:23:16.98`, ~40s after fork):

```text
CommCenter +0x1303c
 <- +0x124214c (loads "kRadioTraceName" / "kRadioTraceProperty")
 <- +0x3436e4 (_dispatch_sync onto TraceService queue)
 <- +0x45278 <- +0x348b54 <- +0x3454f8 (abm::kCommandGetTraceProperty)
 <- +0x462ad4 (bl 0x101b6883c, abm::client::PerformCommand)
 <- AppleBasebandManager +0x2834 (abm::client::Manager::perform)
 <- AppleBasebandManager +0x23c8:
      0x2576f43bc: mov x1, #-1              ; DISPATCH_TIME_FOREVER
      0x2576f43c0: mov x0, x20
      0x2576f43c4: bl  dispatch_group_wait  ; __ulock_wait on 0xcb0f2a974
```

Syslog (`/tmp/boot590_syslog.txt`, covers `11:22:44.437..11:22:52.293`) confirmed:
- `11:22:48.988856 CommCenter(libCommCenterBase.dylib)[106]: Starting BasebandModeManager`
- `11:22:49.023745 CommCenter[106]: [ XX ] Baseband mode set to: kNoBaseband (was kTransitioning)`
- `11:22:49.234085 CommCenter[106]: BasebandManager events enabled`
- `11:22:51.434761 CommCenterMobileHelper[175]: activating connection: mach=true listener=false peer=false name=com.apple.basebandd.xpc` (no reply ever received)
- Zero `"Request to start server"` logs and no `server.main` / `com.apple.telephony.abm` thread in `spindump`.
- `/var/wireless/Library/Preferences/com.apple.AppleBasebandManager.data.plist` still dates from `22H390` (`Dec 18 13:54`, `Radio Type: SI18`, `Baseband Version: 7.03.02`, `ABM Version: AppleBasebandServices_Manager-1249.1`).
- Live `ioreg` confirmed the `22H390` kernel baseband stack is present: `baseband` (`baseband-chipset = "ice18"`), `AppleBasebandD101`, `AppleBasebandPCIICEControl` (`bootstage = 1`), `baseband-pcie@0` (`pci8086,7560`) -> `AppleBasebandPCI`, and `AppleBasebandUserClient` clients (`nfcd`, `CommCenter` x2, `locationd`).
- `/usr/lib/bbmasks/` on the live device contains only donor `D421_*.kdm` and `D431_*.kdm` files (`D331p_*.kdm` are absent).

## 3. Static Root-Cause Trace (`24B156`)

1. `CommCenter24` `BasebandModeManager` (`0x101560de4`) calls `evaluator->vtable[0x10]()`. When it returns `1` (`kNoBaseband`), `0x101560eec` branches directly to `0x101560fe0 -> 0x101561a7c`, logging `"[ XX ] Baseband mode set to: kNoBaseband (was kTransitioning)"`.
2. `BasebandModeEvaluator` factory (`0x10153388c`) calls stub `0x101b64cfc`, resolved via `LC_DYLD_CHAINED_FIXUPS` GOT `0x10249ddf0` to `capabilities::ct::getBasebandBootStrategy()` in `/usr/lib/libTelephonyCapabilities.dylib` (`.19`):
   - `1` -> `BasebandModeEvaluatorAlwaysOn` + `BasebandModeActionUseABMFlexible` (calls `abm::InitServer` / `abm::StartServer`)
   - `2` -> `BasebandModeEvaluatorFlexible`
   - `0` (default) -> `BasebandModeEvaluatorNoBB` (`vtable[0x10]` is literally `mov w0, #1; ret` at `0x101a0a2d0`)
3. `libTelephonyCapabilities.dylib` (`0x1ce3da060`, `24B156` `.19`) calls `getBasebandBootStrategyForProduct(TelephonyProduct)` (`0x1ce3f3d24`), which indexes `UInt32` table `0x1ce4078a0` (`fo = 0x60078a0` in `.19`) for products `0x21..0xda`:
   - `asString(BasebandBootStrategy)` (`0x1ce3fc4a0`) proves `0 = kNone`, `1 = kAlwaysOn`, `2 = kFlexible`.
   - The `getBasebandBootStrategyForProduct` shape (`sub w8, w0, #0x21; cmp w8, #0xb9; b.hi +0x14; adrp+add x9; ldr w0, [x9, w8, uxtw #2]; ret; mov w0, #0; ret`) with table values strictly `{0, 1, 2}` (all three present) is **1-of-1 unique** in `libTelephonyCapabilities.dylib` (17 functions match the bare ret-0 template; only `0x1ce3f3d24` has `base=0x21, max=0xb9, values=[0,1,2]`).
4. Cross-checking `TelephonyProduct` enum values against `24B156` `libTelephonyUtilDynamic.dylib` (`.11`, `0x1a8cc1bb0`..`0x1a8cc549c` and `(num, char)` pairs at `0x1a8d0be18..0x1a8d0be68`) and all three differing `libTelephonyCapabilities.dylib` product tables:

| `TelephonyProduct` | Model | `radio` / `vendor` | `getBasebandBootStrategy` (`0x1ce4078a0`) | `txpower::supportedControlInput` (`0x1ce408ad0`) | `getCarrierBundleBaseDir` (`0x1ce407df8`) |
| --- | --- | --- | --- | --- | --- |
| `0x4f` | `d321` (iPhone XS) | `7` (`ICE18`) / `2` | **`0` (`kNone`)** | `0` | `3` (default) |
| `0x50` | `d331` (iPhone XS Max) | `7` (`ICE18`) / `2` | **`0` (`kNone`)** | `0` | `3` (default) |
| **`0x51`** | **`d331p` (`iPhone11,6`)** | **`7` (`ICE18`) / `2`** | **`0` (`kNone`)** | **`0`** | **`3` (default)** |
| `0x52` | `j317`/`j318` (iPad Pro 11" 1st) | `7` (`ICE18`) / `2` | **`1` (`kAlwaysOn`)** | `2` | `1` (iPad) |
| `0x53` | `j320`/`j321` (iPad Pro 12.9" 3rd) | `7` (`ICE18`) / `2` | **`1` (`kAlwaysOn`)** | `2` | `1` (iPad) |
| `0x54` | `n841` (iPhone XR) | `7` (`ICE18`) / `2` | **`0` (`kNone`)** | `0` | `3` (default) |
| `0x59` | `j210`/`j211` (iPad mini 5) | `7` (`ICE18`) / `2` | **`1` (`kAlwaysOn`)** | `2` | `1` (iPad) |
| `0x5a` | `j217`/`j218` (iPad Air 3) | `7` (`ICE18`) / `2` | **`1` (`kAlwaysOn`)** | `2` | `1` (iPad) |
| `0x5b` | `n104` (iPhone 11) | `8` (`ICE19`) / `2` | **`1` (`kAlwaysOn`)** | `7` | `0` (iPhone) |
| `0x5c` | `d421` (iPhone 11 Pro) | `8` (`ICE19`) / `2` | **`1` (`kAlwaysOn`)** | `7` | `0` (iPhone) |
| `0x5d` | `d431` (iPhone 11 Pro Max) | `8` (`ICE19`) / `2` | **`1` (`kAlwaysOn`)** | `7` | `0` (iPhone) |

5. Verified `24B156` `ICE18` userland support is still present (hypotheses ruled out):
   - `libTelephonyUtilDynamic.dylib` still maps `d331` (`0x50`) and `d331p` (`0x51`) to `vendor = 2` (`libBasebandManagerICE.dylib`).
   - `dyld_shared_cache_arm64e.32` still contains `libBasebandManagerICE.dylib` (`AppleBasebandServices_Manager-1594`, exporting `InitServer` `+0x42f4c`, `StartServer` `+0x434e0`, `StopServer` `+0x43664`, `ShutdownServer` `+0x437e8`), `SI18` (6 hits), `ICE18` (3 hits), and `BBUICE18HashData`/`BBUICE18Programmer` in `libBBUpdaterDynamic.dylib`.
6. Audited all 24 `CommCenter24` callers of `getBasebandBootStrategy()` (`0x101b64cfc`):
   - 19 check `== 2` or `>= 2` (`kFlexible`)
   - 4 (`0x100d9e41c`, `0x100d9e44c`, `0x100d9e47c`, `0x10198f328`) check `== 1` (`kAlwaysOn`, matching `n104`/`d421`/`d431`)
   - 1 (`0x10153388c`) is the `BasebandModeEvaluator` factory (`1` = `AlwaysOn`, `2` = `Flexible`, else `NoBB`)
7. Verified `dyld_shared_cache_arm64e.19` satisfies `DyldSharedCacheLayout` constraints identically to `.01`: single RX mapping (`va=0x1c8400000+0x7d18000, fo=0x0, prot=5/5`), ad-hoc SHA-256 16 KiB `CS_SuperBlob` (`csOff=0x7d18000`, `csSize=0x40000`, `flags=0x2`, `hType=2`, `hSize=32`, `pageLog2=14`, `nCode=8006`).

## 4. Fix Design & Deliberate Non-Changes

### Implemented: `DyldSharedCacheA12BasebandBootStrategyResolver`
- **File:** `Sources/Liter8Core/Resolvers/Userland/DyldSharedCacheA12BasebandBootStrategyResolver.swift`
- **Tests:** `Tests/Liter8CoreTests/Resolvers/Userland/DyldSharedCacheA12BasebandBootStrategyResolverTests.swift`
- **Records emitted on `24B156` `.19` (5 total):**
  - `dsc.telephonycapabilities.boot-strategy.d321` (`0x6007958`: `00000000 -> 01000000`)
  - `dsc.telephonycapabilities.boot-strategy.d331` (`0x600795c`: `00000000 -> 01000000`)
  - `dsc.telephonycapabilities.boot-strategy.d331p` (`0x6007960`: `00000000 -> 01000000`)
  - `dsc.telephonycapabilities.boot-strategy.n841` (`0x600796c`: `00000000 -> 01000000`)
  - `dsc.codesignature.page-6145` (32-byte SHA-256 slot update for 16 KiB page 6145)
- **Fail-closed checks:** unique dylib install name, `CS_CodeDirectory` SHA-256 ad-hoc format, `asString(BasebandBootStrategy)` enum-value proof (`kNone=0`, `kAlwaysOn=1`, `kFlexible=2`), unique `getBasebandBootStrategyForProduct` function and `__TEXT,__const` table strictly spanning `{0,1,2}`, peer corroboration (`0x52,0x53,0x59,0x5a,0x5b,0x5c,0x5d == 1`), uniform clean or already-applied state across all 4 slots, and `preHash`/`postHash` slot verification.
- **No impact on non-hybrid `boot-sep` (`274` records on `22H390`)**: userland DSC resolver is strictly opt-in for `24B156` hybrid Cryptex staging.

### Deliberately NOT Changed
- **`txpower::supportedControlInputForProduct` (`0x1ce4039f0`, `0x1ce408ad0`):** left at `0`. `ICE18` iPads use `2` and `ICE19` iPhones use `7`; the exact `22H390` `d331p` bitmask cannot be measured here because no `22H390` DSC is extracted locally. Do not guess RF/txpower hardware parameters.
- **`getCarrierBundleBaseDirForProduct` (`0x1ce4044c0`, `0x1ce407df8`):** left at `3` (default). `CommCenter24` has 6 callers (`0x1011fd048`, `0x1012afa50`, `0x101334cc4`, `0x1014a0974`, `0x1014a1bcc`, `0x101540c00`); reassess as a follow-up alongside `overrides_D321_D331_N841*` carrier bundles once `abm::server` boots on hardware.
- **`AppleBasebandManager::perform` (`DISPATCH_TIME_FOREVER` at `0x2576f43bc`):** noted as a separate resilience gap in `24B156` `.48` — if `abm::server` genuinely fails to start or exits, `dispatch_group_wait(..., -1)` blocks callers indefinitely. Not patched here so we do not mask an underlying baseband startup failure.
- **`CommCenter` daemon:** left enabled (never disabled).

## 5. Required Shared-File Wiring (Not Edited by Track 2)

1. `Sources/Liter8CLI/Support.swift`:
   - In `resolverGroups["userland"]`, add: `"dsc-a12-baseband-boot-strategy": DyldSharedCacheA12BasebandBootStrategyResolver.name,`
   - In `resolveRecords(named:in:options:)`, add:
     ```swift
     case DyldSharedCacheA12BasebandBootStrategyResolver.name:
         try options.requireNoTuning(resolver: name)
         return try DyldSharedCacheA12BasebandBootStrategyResolver().resolve(in: image)
     ```
2. `Sources/Liter8CLI/PatchCommands.swift`:
   - In `componentDiscussion`, append `dsc-a12-baseband-boot-strategy` under `userland`.
3. `scripts/hybrid_rootfs.py`:
   - Mirror `apply_dsc_a12_va_mask_patch` for `dyld_shared_cache_arm64e.19` (`DSC_SUBCACHE_19_NAME = "dyld_shared_cache_arm64e.19"`, `DSC_BB_STRATEGY_RECORDS_NAME = "dsc-a12-baseband-boot-strategy-records.json"`), invoking `[liter8_executable, "apply", "userland", "dsc-a12-baseband-boot-strategy", ...]` during Cryptex staging, and recording `dscA12BasebandBootStrategyPatch` in `cryptex-manifest.json` (plus symlink check in lines 660-670).

## 6. Verification & Hardware Risks (Unverified)

### Unit & Exact-Artifact Tests
- `swift test --scratch-path /tmp/l8-build-cc --filter DyldSharedCacheA12BasebandBootStrategyResolverTests` → **exit 0** (`4 tests, 0 failures`, `0.219s`):
  - `testResolvesAndAppliesIdempotentlyWithCodeSignatureVerification` — passed (`0.000s`)
  - `testFailsClosedOnMissingOrDuplicateDylibAndMissingEnumProof` — passed (`0.000s`)
  - `testFailsClosedOnAmbiguousTableMixedStateCorruptPreimageAndStaleSignature` — passed (`0.002s`)
  - `testReal24B156Subcache19` (real 125 MiB `24B156` `dyld_shared_cache_arm64e.19`, all 8,006 `CS_CodeDirectory` SHA-256 slots verified after guarded patch + idempotent re-resolve/re-apply) — passed (`0.216s`)
- `swift test --scratch-path /tmp/l8-build-cc --filter DyldSharedCacheA12VAMaskResolverTests` → **exit 0** (`5 tests, 0 failures`, `0.328s`, including `testReal24B156Subcache01`).
- Note: `Liter8Core` + `Liter8CLI` + `Liter8CLITests` + `Liter8CoreTests` compiled cleanly (0 errors, 0 warnings in new files) using `--scratch-path /tmp/l8-build-cc`. Non-hybrid `boot-sep` (`274` records on `22H390`) is untouched; no shared wiring files were edited.

### Hardware Risks / Unverified Items (Watch on First Boot Test)
Because this task did not flash or reboot the live phone, booting `24B156` with `.19` patched is **UNVERIFIED on hardware**. On first boot test, verify:
1. `CommCenter` logs `Baseband mode set to: kAlwaysOn` (not `kNoBaseband`), `libBasebandManagerICE` logs `"Request to start server"`, and `com.apple.basebandd.xpc` registers `listener=true`.
2. `Settings -> General -> About`, `TrollStoreLite`, and `maild`/`siriactionsd`/`UserEventAgent` no longer hit `0x8badf00d` on `CommCenter`.
3. Adjacent cross-track issues that may still affect baseband/cellular after `abm::server` starts:
   - **Track 5 (`#13`) `mpo_priv_grant` EPERM:** `CommCenter` runs as `_wireless` (`uid != 0`), currently denied `priv 0x2714` (`com.apple.private.necp.policies`) and all other `mac_priv_grant` checks by `KernelHybridSandboxResolver`.
   - **Missing donor files (`#13`, verified live):** `/usr/lib/bbmasks/D331p_*.kdm`, `Carrier Bundles/*/overrides_D321_D331_N841*`, and 12 `CountryBundles` are absent from `24B156` rootfs.
   - **`l8fdr.dylib` compatibility:** `CommCenter` weak-loads `l8fdr.dylib` with `/usr/lib/.liter8-fdr-sik-bypass`, but zero `l8fdr` log lines occurred on this boot because `abm::server`/`BBU` never started; verify `AMFDRSealingMapRegisterCustomQueryProvider` works cleanly with `24B156` `libFDR.dylib`.
   - **`txpower` (`0x1ce4039f0` returning `0`)** and **`getCarrierBundleBaseDir` (`0x1ce4044c0` returning `3`)**: verify whether `CommCenter` logs errors or refuses carrier bundles.
   - **Separate deadlock (Track 4 `#11`/`#12`):** `locationd -> identityservicesd -> passd` is independent of `tid 2146` and remains outside Track 2.
4. **Smallest discriminating hardware test:** deploy patched `dyld_shared_cache_arm64e.19` (with updated `page-6145` CS slot), reboot, capture `idevicesyslog` from boot, confirm `"Request to start server"` + `com.apple.basebandd.xpc` `listener=true` + zero `0x8badf00d` when opening `Settings -> General -> About` and `TrollStoreLite`.
