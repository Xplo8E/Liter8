# Hybrid27 Round 7 — `powerd` / `dasd` Battery Bank, `Preferences` Cellular Watchdog, `CommCenter`, & Daemon Health

- **Date:** 2026-12-19
- **Agent:** `powerd-cellular-daemons` (Phase 1, read-only)
- **Target:** `iPhone11,6` (`d331pap`), `24B156` (iOS 27.2.1) userland on `22H390` (iOS 18.7.12) kernel/SEP
- **Active boot:** 2,051-record `boot-kernel.json` (`134` `kernel.hybrid-battery-pack.*` records; `kern.boottime` `19:39:52 +07`, uptime ~3 h at capture)
- **Evidence sources:** Read-only live SSH (port `2261`, `iproxy` cleaned up per call), 15 s unfiltered `idevicesyslog` (`20,963` lines: `460` `<Error>`, `0` `<Fault>`) + 10 s filtered capture, `spindump 106 1`, `launchctl print` across 11 daemons, pulled `.ips` reports (`Preferences-{173754,194406,195220,195402}.ips`, `chronod-194029.ips`, `GSSCred-222319.ips`), read-only `24B156` OS DMG (`powerd`, `dasd`, `batteryintelligenced`, `peakpowermanagerd`, `thermalmonitord`, `CommCenter`, ejected after inspection), `kc24.bin`, and `preboot-stage` DSC extractions (`SettingsCellularUI`, `CTCarrierSpace`, `libTelephonyCapabilities.dylib`). No source files or device state were modified.
- **Privacy:** All battery serials, `MfgData`, `ManufacturerData`, UDIDs, ECIDs, and device-unique identifiers are omitted.

---

## 1. Executive Summary

| Issue | Round 6 Baseline | Round 7 Live Status (`2,051`-record boot) | Exact Root Cause |
| --- | --- | --- | --- |
| `dasd` `VirtualTemperature unavailable` | `50` `<Error>` / 15 s | **FIXED (`0` `<Error>` / 15 s)** | `KernelHybridBatteryPackResolver` (`batterydata-virtualtemp`) now mirrors top-level `VirtualTemperature` into `BatteryData` (live `BatteryData.VirtualTemperature = 3179..3189`). |
| `powerd` `bank[0] not found` | `1` `<Error>` / 15 s | **STILL OPEN (`1` `<Error>` / poll)** | `22H390` lacks `AppleSmartBatteryBank` child node & `BankCount` (`kc24.bin` multi-bank schema); also queried by `batteryintelligenced`, `peakpowermanagerd`, and `thermalmonitord`. |
| `Preferences` `PSUICarrierSpaceManager` `0x8BADF00D` watchdog | `1` `.ips` (`173754`) | **STILL OPEN (`2` new `.ips`: `194406`, `195220`)** | **Root cause proven:** `com.apple.commcenter.carrierspace.xpc` is `active = 0, managed = 1` in `CommCenter[106]` because `24B156` `libTelephonyCapabilities.dylib` dropped A12 iPhones (`0x4f..0x51, 0x54`) from `sSupportsCarrierSpace` (`sub w16, w0, #0x52`, `0x54 -> 0`)! Same mechanism as R3 `com.apple.basebandd.xpc`. |
| `libTelephonyCapabilities` sibling drop | Unreported | **NEW (static proof)** | `sSupportsWirelessModem` (`0x1ce3f7064`, 4 live callers in `CommCenter`) has the exact same `sub w16, w0, #0x52` + `0x54 -> 0` drop; 10 more `ForProduct` functions share `sub #0x52`. |
| `CommCenter` `SliceManager empty` | `1` `<Error>` / 15 s | Benign (`1` `<Error>` / 15 s) | `DataSliceManager` 5G network slicing table is empty on 4G/LTE `d331pap` (not involved in `CarrierSpace`). Baseband **is** up (`basebandVersion: "7.03.02"`, `ABM.Server.RunLoop` running, `com.apple.basebandd.xpc` `active = 1`). |
| `com.apple.gpsd` | `runs = 15`, exit `255` | `runs = 15`, exit `255` (`state = running`, PID `2824` alive 471 s+) | Idle-exit or intermittent exit `255` with 0 `.ips` reports and 0 syslog lines in 15 s+10 s; restart trace not run (read-only). |
| Other daemon health | See §4 | `GSSCred` `SIGTRAP` loop (`runs = 26`), `chronod` `query_displays` (`runs = 2`), `ScreenTimeAgent` absent, `DragUI.druid` exit `1`, `Preferences-195402` `Invalid Page` | Cross-referenced with `@proactive-audit-r7` (#20). |

---

## 2. Finding A — `powerd` `bank[0]` & `dasd` `VirtualTemperature`

### 2.1 `dasd` `VirtualTemperature` — Verified Fixed

- Live `ioreg -r -c AppleSmartBatteryPack -d 1` matches `AppleSmartBattery` with `"ID" = 0`, `"Temperature" = 3179..3200`, `"VirtualTemperature" = 3169..3179`, and **`"BatteryData"."VirtualTemperature" = 3179..3189`**.
- `24B156` `dasd` (`0x100069314..0x1000694c4`) calls `IOServiceMatching("AppleSmartBatteryPack")` and reads CFStrings `0x100226ad8` (`"BatteryData"`) -> `0x100226af8` (`"VirtualTemperature"`), logging via `0x100226ab8` (`"batteryTemperatureReader"`).
- Round 7 live captures: **`0`** `VirtualTemperature unavailable` or `Unable to get valid battery temperature` errors in 15 s (`com.apple.dasd.batterytemperature.datacollection` transaction started and released cleanly in 10.5 ms at `22:35:41.104..114`).

### 2.2 `powerd` `_readPackAndBankBatteryData: bank[0] not found` — Open Root Cause

Live `powerd[51]` log (`22:35:41` and `22:39:21`):
```text
powerd[51] <Debug>: Found AppleSmartBatteryPack with ID 0
powerd[51] <Debug>: Pack 0: Found BatteryData dictionary
powerd[51] <Notice>: _findBankEntryByIndex: AppleSmartBatteryBank[0] not found (totalChildren=1)
powerd[51] <Error>: _readPackAndBankBatteryData: bank[0] not found in IORegistry (bankCount=1)
```
Live `ioreg -r -c AppleSmartBatteryBank -d 1` is empty, while `AppleSmartBattery` has 1 child: `AppleBatteryAuth -> AppleAuthCPRelay`.

**Binary evidence across `24B156` `kc24.bin` and 4 userland daemons:**
- `kc24.bin` schema: `AppleSmartBatteryPack` (`ID`, `BankCount`) -> child `AppleSmartBatteryBank` (`PackID`, `BankID`, `BatteryData`) -> optional child `AppleSmartBatteryCell` (`CellID`, `CellData`).
- **`powerd`** (`0x10004ace8..0x10004b358`):
  - Reads CFString `0x1000aa860` (`"BankCount"`) from `AppleSmartBatteryPack`; if absent, defaults `bankCount = 1` (`mov w8, #0x1` at `0x10004ace8`).
  - `_findBankEntryByIndex` (`0x10004aee8..0x10004b084`) iterates `IORegistryEntryGetChildIterator(pack, "IOService", &iter)` looking for a child satisfying `IOObjectConformsTo(child, "AppleSmartBatteryBank")`, reads `"BatteryData"` (`0x1000a7fa0`), then iterates `"AppleSmartBatteryCell"` children (`0x10004b168..0x10004b348`, silently accepting `cellCount = 0` with no error).
- **`peakpowermanagerd`** (`0x10000e4dc`, `0x100011034`): reads `"BankCount"` on `AppleSmartBatteryPack` (`-[BatteryModelDataHandler getNumberOfBatteryBanks]`, logs `"BankCount property null"` when missing) and matches `IOServiceMatching("AppleSmartBatteryBank")` reading `"BatteryData"`.
- **`batteryintelligenced`** (`0x10002ddc4`, `0x1000305a8`): matches `IOServiceMatching("AppleSmartBatteryBank")` with `"PackID"` (`0x1000305f4`).
- **`thermalmonitord`** (`0x1000068c4`, `0x1000318c0`): matches `IOServiceMatching("AppleSmartBatteryBank")` with `IOPropertyMatch: { "PackID": packID }` (`0x100081738`) and reads `"BatteryData"` (`0x1000816d8`) for `ChemID`.

### 2.3 Phase 2 Fix Design (Battery Bank)

Extend `Sources/Liter8Core/Resolvers/Kernel/KernelHybridBatteryPackResolver.swift` (hybrid-only; `boot-sep` stays untouched) — do **not** emit a dummy `BankCount = 0` (breaks `thermalmonitord`, `batteryintelligenced`, and `peakpowermanagerd`), and do **not** synthesize fake `AppleSmartBatteryCell` nodes (`powerd` accepts 0 cells cleanly):

1. Keep existing `AppleSmartBatteryPack` superclass, `ID = 0`, `PackIndex = 0` on `AppleBatteryAuth`, and `BatteryData.VirtualTemperature` mirroring.
2. Publish `"BankCount" = 1` (32-bit `OSNumber`) on `AppleSmartBattery` inside `AppleSmartBattery::start` (fixes `peakpowermanagerd` `"BankCount property null"` and makes `powerd` explicit).
3. Expose an `AppleSmartBatteryBank` child under `AppleSmartBattery` carrying `"PackID" = 0`, `"BankID" = 0`, and mirroring `"BatteryData"` from `AppleSmartBattery`:
   - **Option A (smallest, zero new `IOService` subclass/lifetime):** insert `"AppleSmartBatteryBank"` `OSMetaClass` above `AppleBatteryAuth` (preserving `getClassName() == "AppleBatteryAuth"` and `BatteryUsageUI`'s `IOParentMatch = { AppleBatteryAuth, PackIndex: 0 }`), publish `"PackID" = 0` and `"BankID" = 0` in `AppleBatteryAuth::start`, and mirror `newDict` (`BatteryData`) onto the `AppleBatteryAuth` child inside the `batteryDataSetCall` hook. *Phase 2 must first verify `AppleBatteryAuth` lookup/lifetime safety when `AppleSmartBattery` publishes `BatteryData` (e.g., via `getChildEntry` or cached weak/retained safety under `KC22` init ordering).*
   - **Option B (strict topology match):** allocate and attach a minimal `IOService` sibling child conforming to `"AppleSmartBatteryBank"` in `AppleSmartBattery::start` with `PackID = 0`, `BankID = 0`, and updated `BatteryData`. More faithful to `24B156`, slightly larger cave/vtable footprint.

*(Cave capacity check: longest `com.apple.kernel` zero run still has `~800+` free words between `KernelHybridBatteryPackResolver` `[2304..2433]` and `KernelExecSetuidResolver` `[3279..3353]`.)*

**Phase 2 files:**
- `Sources/Liter8Core/Resolvers/Kernel/KernelHybridBatteryPackResolver.swift`
- `Tests/Liter8CoreTests/Resolvers/Kernel/KernelHybridBatteryPackResolverTests.swift` (update record count, add negative tests for missing `AppleBatteryAuth` bank anchor / partial patch, verify real `22H390` kernelcache + zero overlap with `boot-kernel.json`).
- Fresh-install integration: already wired into `KernelBootHybridSEPResolver` (`KernelPlanResolvers.swift:201`) and `Support.swift:70`, so rebuilding `boot-hybrid-sep` picks it up automatically.

---

## 3. Finding B — `Preferences` `PSUICarrierSpaceManager` `0x8BADF00D` Watchdog & `libTelephonyCapabilities`

### 3.1 Live Proof

- All three `Preferences` cellular watchdogs (`Preferences-2026-12-19-173754.ips` 10 s scene-update; current-boot `Preferences-2026-12-19-194406.ips` & `195220.ips` 5 s process-exit) freeze on `com.apple.main-thread` at the exact same stack:
  ```text
  libsystem_kernel.dylib: semaphore_wait_trap+8
  libdispatch.dylib:      _dispatch_semaphore_wait_slow+156
  SettingsCellularUI:     -[PSUICarrierSpaceManager capabilities]+260
  SettingsCellularUI:     -[PSUICarrierSpaceManager supportsSweetgum]+32
  SettingsCellularUI:     -[PSUICarrierSpaceManager refresh]+64
  SettingsCellularUI:     -[PSUICellularController init]+432
  ```
- **`SettingsCellularUI` (`0x2aa839f88..0x2aa83a088`):** calls `[self.carrierSpaceClient getCapabilities:^{ ... }]` over `com.apple.commcenter.carrierspace.xpc` (`CTCarrierSpace` `kCarrierSpaceXpcServiceName`) and waits with **`DISPATCH_TIME_FOREVER`** (`mov x1, #-1` at `0x2aa83a084`) on the main thread.
- **`CommCenter[106]` IS alive with working baseband:** `preboot-stage` `dyld_shared_cache_arm64e.19` has all 4 A12 entries set to `1` (`kAlwaysOn` at offsets `100694360, 100694364, 100694368, 100694380`), `spindump 106 1` confirms `ABM.Server.RunLoop` running (`libBasebandManagerICE.dylib + 1535712`), and `GSSCred-222319.ips` reports `"basebandVersion": "7.03.02"`.
- **Smoking gun from `launchctl print system/com.apple.CommCenter`:**
  ```text
  "com.apple.basebandd.xpc"               = { port = 0x24903, active = 1, managed = 1 }
  "com.apple.commcenter.xpc"              = { port = 0x24803, active = 1, managed = 1 }
  "com.apple.commcenter.coretelephony.xpc"= { port = 0x24003, active = 1, managed = 1 }
  "com.apple.commcenter.carrierspace.xpc" = { port = 0x23f03, active = 0, managed = 1 }  <-- NEVER CHECKED IN
  "com.apple.commcenter.atcs.xpc"         = { port = 0x24303, active = 0, managed = 1 }
  ```
  Because `managed = 1`, `launchd` retains port `0x23f03` and queues `NSXPCConnection` messages indefinitely instead of returning `XPC_ERROR_CONNECTION_INVALID` — **the exact same deadlock mechanism as Round 3's `com.apple.basebandd.xpc`**.
- `Preferences` entitlements in `24B156` include `com.apple.CommCenter.fine-grained: [carrier-settings, carrier-space]` and `com.apple.commcenter.carrierspace.xpc`.

### 3.2 Exact Root Cause in `24B156` `libTelephonyCapabilities.dylib` (`dyld_shared_cache_arm64e.19`)

1. In `CommCenter` (`0x1017f9ee8 -> 0x101402c90`):
   - `0x101402cd0: bl capabilities::ct::supportsCarrierSpace()`
   - `0x101402cd8: cbz w0, 0x101403318` (returns null `shared_ptr`, skipping `CarrierSpaceController` registration at `0x1017f9f24` and leaving `com.apple.commcenter.carrierspace.xpc` un-listened at `active = 0`).
2. In `24B156` `/usr/lib/libTelephonyCapabilities.dylib`:
   - `capabilities::ct::supportsCarrierSpace()` (`0x1ce3f6f2c`) and `supportsCarrierSpaceForProduct` (`0x1ce3f6fe4`) both jump to `sSupportsCarrierSpace(TelephonyProduct)` (`0x1ce3f6fa8`):
     ```arm64
     0x1ce3f6fa8: sub  w16, w0, #0x52    ; table starts at 0x52 (j317/j318 iPad)!
     0x1ce3f6fac: cmp  w16, #0x88
     0x1ce3f6fb0: b.hi 0x1ce3f6fdc       ; returns 0 (false) for d321 (0x4f), d331 (0x50), d331p (0x51)!
     ```
   - Jump-table values (`0x1ce3e0a60`, `adr_va = 0x1ce3f6fcc`):
     - `0x52 (j317)`: `1`, `0x53 (j320)`: `1`, **`0x54 (n841)`: `0`**, `0x55..0x58`: `0`, `0x59 (j210)`: `1`, `0x5a (j217)`: `1`, `0x5b (n104)`: `1`, `0x5c (d421)`: `1`, `0x5d (d431)`: `1`, `0x5e..0x5f`: `1`.
   - All four dropped A12 iPhones (`0x4f`, `0x50`, `0x51`, `0x54`) return `false (0)`.
3. **Sibling defects discovered in `libTelephonyCapabilities.dylib`:**
   - `sSupportsWirelessModem(TelephonyProduct)` (`0x1ce3f7064`, jump table `0x1ce3e0c84`) has the **exact same** `sub w16, w0, #0x52` + `0x54 -> 0` (while `0x52/0x53/0x59/0x5a/0x5b/0x5c/0x5d/0x5e/0x5f` are `1`, `0x55..0x58` are `0`), and has **4 live callers** in `CommCenter` (`0x1000224f8`, `0x100258a9c`, `0x100397b10`, `0x10139a3b4`).
   - 10 additional functions also start at `sub wX, w0, #0x52` (should be audited separately in Phase 2 rather than blindly flipped):
     `supportsDynamicSID`, `supportsDualSIMSingleStackWithCrossMapping`, `sGetProvisioningProfileSupport`, `supportsDualSIMSingleStackWithCrossMappingForProduct`, `sSupportsCellularPlanInfoInCloud`, `supportsDynamicSIDForProduct`, `activationSIMInfoHardwareSlotBased`, `activationSIMInfoHardwareSlotBasedForProduct`, `sSupportsIntelligentConnectivity`, `sSupportsCarrierOutageUserNotification`.

### 3.3 Phase 2 Fix Design (`libTelephonyCapabilities.dylib` in `dyld_shared_cache_arm64e.19`)

Fix at the owning layer (matching `DyldSharedCacheA12BasebandBootStrategyResolver`) — do **not** stub `PSUICarrierSpaceManager` in `Preferences` or drop `com.apple.commcenter.carrierspace.xpc` from `com.apple.CommCenter.plist`:

1. Keep `0x55..0x58` untouched (`false`). Enable **only** the 4 A12 iPhone `TelephonyProduct` enum values (`0x4f d321`, `0x50 d331`, `0x51 d331p`, `0x54 n841`) in `sSupportsCarrierSpace` (`0x1ce3f6fa8`) and — after verifying each of the 4 `CommCenter` callers is safe — `sSupportsWirelessModem` (`0x1ce3f7064`).
2. Because `0x4f, 0x50, 0x51` are `< 0x52` and `libTelephonyCapabilities.dylib.__TEXT,__text` has `0` interior zero bytes:
   - Locate a verified, aligned executable zero-padding cave in `dyld_shared_cache_arm64e.19` within branch range (or inspect `0x1ce3f6f2c` / `0x1ce3f6fe4` reachability and reuse `.19` inter-dylib alignment slack — must be measured in Phase 2), emit a tiny pure-register trampoline returning `1` when `w0 ∈ {0x4f, 0x50, 0x51, 0x54}` and otherwise jumping back to the original `sub w16, w0, #0x52` + Spectre-safe jump table intact, and update the affected 16 KiB `CS_CodeDirectory` SHA-256 page slot(s) atomically.
   - Alternative if no `.19` executable padding is suitable: check `sSupportsCarrierSpace`'s jump-table slot for `0x54` (1-word data patch) + check whether `sSupportsCarrierSpace` can branch to an inline rewrite that preserves the `cmp w16, #0x88; b.hi` guard.
3. Also verify on hardware after patching that:
   - `launchctl print system/com.apple.CommCenter` shows `"com.apple.commcenter.carrierspace.xpc"` `active = 1`.
   - `CarrierSpaceController` logs `"CarrierSpace is not supported"` cleanly when no SIM / carrier bundle supports CarrierSpace (and `Preferences -> Cellular` opens immediately without hanging).
   - `com.apple.commcenter.atcs.xpc` (`active = 0`) is checked separately to confirm no client hangs on it.

**Phase 2 files:**
- New `Sources/Liter8Core/Resolvers/Userland/DyldSharedCacheA12TelephonyCapabilitiesResolver.swift` (or opt-in extension of `DyldSharedCacheA12BasebandBootStrategyResolver.swift` — recommend a separate companion resolver on `.19` so the existing 5-record baseband-boot-strategy oracle stays crisp and fail-closed).
- `Sources/Liter8CLI/Support.swift` & `Sources/Liter8CLI/PatchCommands.swift` (CLI registration).
- `scripts/hybrid_rootfs.py` (invoke after `dsc-a12-baseband-boot-strategy` on staged `.19`, record metadata in `hybrid-cryptex-manifest.json`).
- `device/sshrd_hybrid_transplant.sh` (include new manifest flag alongside `dscA12BasebandBootStrategyPatch` at lines `1048`, `1109`).
- New `Tests/Liter8CoreTests/Resolvers/Userland/DyldSharedCacheA12TelephonyCapabilitiesResolverTests.swift` + update `Tests/hybrid-provision-tests.py`.

---

## 4. Other Daemon Health & `launchctl` Audit (Live `2,051`-record Boot)

| Daemon | PID / `runs` | Last Exit / State | Notes / Owner |
| --- | --- | --- | --- |
| `com.apple.powerd` | `51` / `1` | never exited (`running`) | Healthy except §2.2 `bank[0]` error |
| `com.apple.dasd` | `88` / `1` | never exited (`running`) | `0` `VirtualTemperature` err; `4x` `Activity not tracked` + `2x` `No group name` in 15 s (low priority) |
| `com.apple.batteryintelligenced` | `1697` / `3` | `LONGIDLE_EXIT` (`running`) | Idle-exited cleanly; reads `AppleSmartBatteryBank` (§2.2) |
| `com.apple.peakpowermanagerd` | `-` / `3` | `LONGIDLE_EXIT` (`not running`) | Idle-exited cleanly; reads `BankCount` + `AppleSmartBatteryBank` (§2.2) |
| `com.apple.thermalmonitord` | `68` / `1` | never exited (`running`) | Healthy; reads `AppleSmartBatteryBank` + `PackID` (§2.2) |
| `com.apple.CommCenter` | `106` / `1` | never exited (`running`) | `ABM.Server.RunLoop` active, `basebandd.xpc` `active = 1`, `carrierspace.xpc` **`active = 0`** (§3), `atcs.xpc` `active = 0`, `1x` `SliceManager empty` |
| `com.apple.gpsd` | `2824` / `15` | exit `255` (`running`, alive `471 s+`) | Still needs syslog across a restart (`@proactive-audit-r7` #20) |
| `com.apple.chronod` | `267` / `2` | `SIGABRT` (`running`) | `chronod-194029.ips` `query_displays()+1772` at boot `+37 s` |
| `com.apple.GSSCred` | `-` / `26` | `SIGTRAP` (`spawn scheduled`) | `GSSCred-222319.ips` `os_log_set_client_type+124`; `@proactive-audit-r7` proposes moving to `kHardDeny` in `lhook.c` |
| `com.apple.DragUI.druid` | `-` / `3` | exit `1` (`not running`) | Open (`@proactive-audit-r7`) |
| `com.apple.ScreenTimeAgent` | — | **Not found in `system`** | Causes `ScreenTimeWidgetExtension` `CoreData` / `NSXPCStore` errors |
| `Preferences-195402.ips` | — | `EXC_BAD_ACCESS` / `CODESIGNING Invalid Page` | `PC=0xc0ebf8000` in `-[NSConcreteMapTable setObject:forKey:]+112` <- `UIView _removeGeometryChangeObserver:` <- `UIPredictionViewController _teardownHostedView` (separate from Cellular watchdog; matches R6 §2.5 corruption class) |

*(Round 7 15 s syslog summary: `cfprefsd` `385`, `wifid` `32` `LQM-WiFi`, `usermanagerd` `18` persona lookup, `ScreenTimeWidgetExtension` `10`, `dasd` `6`, `backupd` `5`, `powerd` `1`, `geod` `1`, `runningboardd` `1` SpringBoard launch entitlement, `CommCenter` `1` `SliceManager empty`; **`0` `<Fault>`**.)*

---

## 5. Unverified Items & Smallest Discriminating Checks

1. **`dyld_shared_cache_arm64e.19` cave layout:** not yet scanned in Phase 1; measure aligned executable padding (within ±128 MiB of `0x1ce3f6fa8` / `0x1ce3f7064`) before choosing the trampoline placement in Phase 2.
2. **Effect of enabling `sSupportsCarrierSpace` & `sSupportsWirelessModem` on `d331pap`:** static disassembly shows `CarrierSpaceController` handles unsupported carrier bundles cleanly, but **hardware-unverified** until booted; check `launchctl print system/com.apple.CommCenter` (`carrierspace.xpc` `active = 1`) and open `Settings -> Cellular`. Also inspect the 4 `CommCenter` callers of `supportsWirelessModem()` before enabling it.
3. **`com.apple.commcenter.atcs.xpc` (`active = 0`):** not yet checked whether any daemon blocks on it.
4. **`AppleSmartBatteryBank` Option A vs Option B:** verify `AppleBatteryAuth` lifetime and lock ordering inside `KC22` `AppleSmartBatteryManagerEmbedded` before editing `KernelHybridBatteryPackResolver.swift`.
5. **`com.apple.gpsd` exit `255`:** restart trace not run (read-only Phase 1); capture `idevicesyslog` across a restart of `com.apple.gpsd` to identify the exact exit cause.
6. **`dasd` long-window check:** `0` `VirtualTemperature` errors observed over 15 s + 10 s live captures including a `batterytemperature.datacollection` cycle; confirm across extended uptime / battery-drain cycles.
