# Hybrid iOS 27.2.1 (`24B156`) on `22H390` A12 (`iPhone11,6` / `d331pap`) — Round 4 Track 4: `Battery Health` Spinner & `iPhone Storage` Freeze

- **Date:** 2026-12-19
- **Track:** 4 (`settings-battery-storage`)
- **Device / binaries inspected:** Live `iPhone11,6` (`d331pap`) on `22H390` kernel + `24B156` userland/Cryptex (read-only inspection; no reboot, no erase, no device writes); pulled `2026-12-19` `.ips` logs (443 files), `/tmp/boot590_syslog.txt`, `/tmp/boot744_syslog.txt`, `22H390` `kernelcache.release.iPhone11,2_4_6` (`KC22`), `24B156` `kc24.bin` (`KC24`), and read-only `24B156` OS/Cryptex DMGs.
- **Note on privacy:** Battery serial numbers and device-unique identifiers are redacted throughout this report.

## 1. Executive Summary

| Symptom | Root Cause | Owning Fix | Status |
| --- | --- | --- | --- |
| `Settings -> General -> iPhone Storage` freezes `Preferences` | `StorageSettingsUI` allocates `MSPStorageTipsManager` -> `GeoServices` -> synchronous XPC call to `com.apple.geod`, which is throttled by `launchd` after crashing **11 times** in `libsystem_kernel.dylib:os_channel_init_ring` (`SIGTRAP`). Secondary storage daemons (`spaceattributiond`, `deleted`, `deleted_helper`, `CacheDelete*`, `amsondevicestoraged`) are alive and unblocked. | Track 1 (`net-skywalk-crash`, `KernelHybridSkywalkSchemaResolver`) | No separate Storage kernel patch needed; re-verify after Track 1's Skywalk fix boots on hardware. |
| `Settings -> Battery -> Battery Health` loads endlessly | `24B156` `powerd` and `BatteryUsageUI` require `24B156`'s multi-pack IORegistry schema (`AppleSmartBatteryPack` with `"ID"`, and `"PackIndex"` on `AppleBatteryAuth`). `22H390` `KC22` exposes only `AppleSmartBattery -> AppleBatteryAuth -> AppleAuthCPRelay` with none of those names. `powerd` therefore fails with `kIOReturnNotFound` (`0xe00002f0`), sets `authState=-1`, `serviceFlags=0xa00004`, `serviceState=-1`, `ncc=0`, and `BatteryUsageUI` turns on `isAuthSpinner = YES` forever. | New `KernelHybridBatteryPackResolver` (`kernel-hybrid-battery-pack`, 86 records; non-hybrid `boot-sep` 274 records untouched) | Implemented and verified (`4/4` tests pass including real `22H390` kernelcache & disjointness vs 744 `boot-kernel.json` records); awaiting coordinator shared wiring + hardware boot verification. |

## 2. Problem 1: `Settings -> General -> iPhone Storage` Freeze

### 2.1 Complete Triage of `Preferences-2026-12-19-13*.ips`

All 6 `Preferences` logs from the `13:29` 744-record boot (`24B156`) were inspected (earlier `112354`/`112436`/`112705`/`112839.ips` logs were Round 3 `CommCenter` `tid 2146` deadlocks documented in `docs/research/2026-12-19-hybrid27-round3-settings-about.md`):

| Log | `bug_type` | `pid` | Watchdog | Blocking Target / Key Stack |
| --- | --- | --- | --- | --- |
| `Preferences-2026-12-19-133038.ips` | `509` (stackshot) | `466` | 10s scene-update | `passd.in-app-payment` / `passd.payment` / `identityservicesd.nsxpc` (throttled) |
| `Preferences-2026-12-19-133353.ips` | `509` (stackshot) | `853` | 5s process-exit | `+[AAURLConfiguration(Deprecated) _urlConfigurationWithError:]` (main), `-[AARequester start]`, `TID 19933` `TH_RUN` in Swift metadata decode (`getLibPrespecializedTypeDescriptor`) |
| **`Preferences-2026-12-19-134059.ips`** | **`509` (stackshot)** | **`951`** | **5s process-exit (`0x8BADF00D`, `uptime=770`)** | **`StorageSettingsUI` -> `MSPStorageTipsManager` -> `GeoServices` -> `com.apple.geod` (throttled by `launchd`)** |
| `Preferences-2026-12-19-134328.ips` | `509` (stackshot) | `1303` | 5s process-exit | `-[CBXpcConnection _sendBarrier]` (`bluetoothd` throttled; 16x Skywalk crashes in `13*`) |
| `Preferences-2026-12-19-134548.ips` | `309` | `1365` | 5s process-exit | `-[CBXpcConnection _sendBarrier]` |
| `Preferences-2026-12-19-134705.ips` | `309` | `1434` | 5s process-exit | `-[CBXpcConnection _sendBarrier]` |

### 2.2 Exact Blocking Stack (`Preferences-2026-12-19-134059.ips`)

- Termination: `code: 2343432205` (`0x8BADF00D`), `[app<com.apple.Preferences>:951] Failed to terminate gracefully after 5.0s`, `WatchdogEvent: process-exit`, `WatchdogVisibility: Foreground`, app CPU time `0.019s`.
- Process `turnstileInfo` / `waitInfo`:
  - `thread 21433: mach_msg receive on port 0x2b4a7ee44b83b259 name 0x8f07`
  - `thread 21433: turnstile blocked on task pid 1, hops: 3, priority: 47 (com.apple.geod (service throttled by launchd))`
- Main thread (`TID 21433`, `com.apple.main-thread`, `TH_WAIT`) call chain:

```text
Settings.SettingsPaneView.init(recipe:)
 -> Settings._SettingsExperiencePluginLoading.loadBody()
 -> Preferences +0xd1e74
 -> StorageSettingsUI (UUID EE247452-AAE9-3452-ACC2-3A90836EF55E) +0x75af4
 -> +0x2ac3c -> +0x2d154 -> +0x2c870 -> +0x5b9c0
    (allocates/initializes MSPStorageTipsManager)
 -> -[MSPStorageTipsManager init] (MapsSupport)
 -> _GEOConfigAddBlockListenerForKey
 -> ____initKeyChangeListeners_block_invoke
 -> GeoServices internal (+0x1042f800, XPC session setup)
 -> XPC.XPCSession.sendSync(message:) (+0xff74cfc / +0xff74db8 / +0xff74d40)
 -> _xpc_session_send_message_with_reply_sync (+0x5cf06c)
 -> mach_msg2_trap -> BLOCKED on com.apple.geod (service throttled by launchd)
```

In the pulled `2026-12-19-13*.ips` crash logs:
- `geod-2026-12-19-13*.ips`: **11 crashes** (Skywalk `libsystem_kernel.dylib:os_channel_init_ring` `SIGTRAP`, Track 1 `net-skywalk-crash`).
- `bluetoothd-2026-12-19-13*.ips`: **16 crashes** (same Skywalk root cause; explains the 3 `CBXpcConnection` Settings watchdogs).

### 2.3 Secondary Storage Daemons Checked & Ruled Out

All 6 storage-related daemons in `Preferences-2026-12-19-134059.ips` were alive with `0` blocked threads (`waitInfo: None`, `turnstileInfo: None`):

| Process | PID | Threads | Blocked Threads |
| --- | --- | --- | --- |
| `spaceattributiond` | `229` | `2` | `0` |
| `deleted` | `264` | `2` | `0` |
| `deleted_helper` | `520` | `2` | `0` |
| `CacheDeleteAppContainerCaches` | `524` | `3` | `0` |
| `MobileBackupCacheDeleteService` | `527` | `2` | `0` |
| `amsondevicestoraged` | `432` | `2` | `0` |

In `/tmp/boot744_syslog.txt`, `cloudd`, `itunesstored`, `fileproviderd`, and `installcoordinationd` all registered their `CacheDelete` endpoints (`result: 0`), `appstored` registered `com.apple.appstored.CacheDeleteUpdate` with `dasd`, and `spaceattributiond[229]` only logged one transient `connection:reject` from exiting pid `269` followed immediately by `fileindexerd[318]` connecting cleanly. Live `df -h` reported normal APFS mounts (`/dev/disk1s1` 22Gi used, `/dev/disk1s2` 13Gi used, 196Gi available).

**Conclusion:** Do not add a speculative Storage kernel patch. Track 1's `KernelHybridSkywalkSchemaResolver` fixes `geod` (and `bluetoothd`), unblocking `MSPStorageTipsManager` when `iPhone Storage` opens.

---

## 3. Problem 2: `Settings -> Battery -> Battery Health` Endless Spinner

### 3.1 Kernel Schema Break (`KC22` vs `KC24`)

Substring scan across the two kernelcaches:
- `KC22` (`22H390` `kernelcache.release.iPhone11,2_4_6`): `[]` — **absent:** `AppleSmartBatteryPack`, `AppleSmartBatteryBank`, `PackIndex`, `PackID`.
- `KC24` (`24B156` `kc24.bin`): `['AppleSmartBatteryPack', 'AppleSmartBatteryBank', 'PackIndex', 'PackID']`.

Live `ioreg` on the booted `iPhone11,6` (`22H390` kernel):

```text
AppleSMCKeysEndpoint
 +- AppleSmartBatteryManager (com.apple.driver.AppleSmartBatteryManagerEmbedded)
     +- AppleSmartBattery
         +- AppleBatteryAuth ("TrustedBatteryEnabled" = No)
             +- AppleAuthCPRelay (no "PackIndex" on parent)
```

`AppleSmartBattery` still populates real battery telemetry (`NominalChargeCapacity=2111`, `DesignCapacity=3156`, `CycleCount=2806`, `AppleRawMaxCapacity=2160`, `BatteryData={...}`). `AppleAuthCPRelay` reports `AuthPassed = Yes`, `AuthFullPass = Yes`, `FdrValidationStatus = "Fail"`, `isTrusted = No`, `isTrustedForUI = No`.

### 3.2 Observed Runtime Failure (`boot590_syslog.txt` & `boot744_syslog.txt`)

From `/tmp/boot590_syslog.txt` (`powerd[51]`):

```text
25039: Dec 19 11:22:45.852171 powerd[51] <Debug>: Pack entry not found
25040: Dec 19 11:22:45.852180 powerd[51] <Error>: Failed to extract auth state from service (status=0xe00002f0)
...
35511: Dec 19 11:22:46.436621 powerd[51] <Error>: Failed to get auth state for pack (packId=0 status=0xe00002f0)
35514: Dec 19 11:22:46.436637 powerd[51] <Debug>: Battery health auth gate check (authState=-1)
35515: Dec 19 11:22:46.436642 powerd[51] <Debug>: Battery health service state determined (serviceState=-1 serviceFlags=0x800004 batteryInfoSupported=0)
35517: Dec 19 11:22:46.436653 powerd[51] <Error>: Failed to calculate NCCP (status=0xe00002d8 ncc=0 designCap=0)
35518: Dec 19 11:22:46.436657 powerd[51] <Error>: Failed authentication when setting health data (packId=0 serviceFlags=0xa00004 serviceState=-1, ncc=0)
```

From `/tmp/boot744_syslog.txt` (`dasd[88]`, 10+ occurrences in the first 6 seconds of boot):

```text
5548: Dec 19 13:29:22.410969 dasd[88] <Error>: No match for AppleSmartBatteryPack IOService
```

### 3.3 Exact `24B156` `powerd` & `BatteryUsageUI` Disassembly Evidence

1. **`powerd` auth-state extraction** (`/System/Library/CoreServices/powerd.bundle/powerd`, `0x10003ad14`): walks parents of `AppleAuthCPRelay` testing `IOObjectConformsTo(entry, "AppleSmartBatteryPack")`, reads `"ID"` (`kCFNumberSInt32Type = 3`) from that pack, and reads `"isTrustedForUI"` from `AppleAuthCPRelay`. When no parent conforms to `AppleSmartBatteryPack`, it logs `"Pack entry not found"` and returns `0xe00002f0` (`kIOReturnNotFound`), forcing `authState = -1`.
2. **`powerd` auth-gate flags** (`0x10004e0c0..0x10004e148`):
   - `authState` in `{1, 2}`: sets `w22 = 1` (authorized).
   - `authState == 0` (`isTrustedForUI == No`): ORs `0x400000` into `*flags` (`0x10004e144: mov w8, #0x400000`) and returns `w22 = 0`.
   - `authState == -1` (lookup failed / `nil`): ORs `0x800000` into `*flags` (`0x10004e100: mov w8, #0x800000`) and returns `w22 = 0`.
3. **`powerd` `calculateNCCP` caller** (`0x10004e614 -> 0x10004ecd4`): runs regardless of `authState == 0`. It matches `IOServiceMatching("AppleSmartBatteryPack")` and `"ID"`, reading `NominalChargeCapacity` and `DesignCapacity`. When `ncc` is outside `1..150`, `0x10004e61c..0x10004e628` ORs `0x200000` into `serviceFlags` (producing `0x800004 | 0x200000 = 0xa00004` in `boot590_syslog.txt`). With `AppleSmartBatteryPack` + `ID = 0` present, `ceil(2111 / 3156 * 100) = 67` is in range, so `0x200000` is cleared.
4. **`powerd` `serviceState` mapping** (`0x100045690..0x1000456ac`):
   - Bit `22` (`0x400000`, `isTrustedForUI == No`): `mov w21, #0xc` -> **`serviceState = 12`** (`serviceFlags = 0x400004`).
   - Mask `0x800400` (`authState == -1`): `mov w21, #-1` -> **`serviceState = -1`** (`serviceFlags = 0x800004` / `0xa00004`).
5. **`BatteryUsageUI` endless spinner** (`/System/Library/PreferenceBundles/BatteryUsageUI.bundle/BatteryUsageUI`, `0x203f0..0x20434`):
   - `0x20424: cmn w21, #0x1` (`overallServiceState == -1`)
   - `0x20428: b.ne 0x20438`
   - `0x2042c..0x20434`: calls `setIsAuthSpinner:YES` (1-second repeating timer / `PSHeaderSpinner`).
   - Any value other than `-1` (including `12`) exits the spinner. `BatteryUsageUI` `getAuthDataForPackIndex:` also matches `AppleAuthCPRelay` with `IOParentMatch = { AppleBatteryAuth, IOPropertyMatch: { PackIndex: packIndex } }`.

### 3.4 Other `24B156` Consumers Verified

Standalone binaries scanned in `24B156` OS image:
- `dasd`: `['AppleSmartBatteryPack']` (actively logs errors in `boot744_syslog.txt`)
- `batteryintelligenced`: `['AppleSmartBatteryPack', 'AppleSmartBatteryBank', 'PackIndex']`
- `peakpowermanagerd`: `['AppleSmartBatteryPack', 'AppleSmartBatteryBank', 'PackIndex']`
- `thermalmonitord`: `['AppleSmartBatteryBank']`

`PowerUI` (in DSC), `Powerlog*`, `libMobileGestalt.dylib`, and `libZhuGeArmory.dylib` also reference pack metadata. `AppleSmartBatteryBank` is deliberately **not** shimmed in this round because `powerd` and `BatteryUsageUI` do not require it and zero crashes were observed from `batteryintelligenced`, `peakpowermanagerd`, or `thermalmonitord`.

---

## 4. Semantic Kernel Fix: `KernelHybridBatteryPackResolver`

- **Resolver:** `Sources/Liter8Core/Resolvers/Kernel/KernelHybridBatteryPackResolver.swift` (`kernel-hybrid-battery-pack`)
- **Tests:** `Tests/Liter8CoreTests/Resolvers/Kernel/KernelHybridBatteryPackResolverTests.swift`
- **Plan scope:** Hybrid-only (`kernel-boot-hybrid-sep`). Non-hybrid `boot-sep` (`274` records on `22H390`) is completely untouched.
- **Total records emitted on `22H390`:** `86` (`83` cave words + `3` hook branches).

### 4.1 Cave Allocation (`com.apple.kernel.__TEXT_EXEC,__text` Longest Zero Run)

In `KC22`, the longest zero run is `fo = 0xe48b98` (`va = 0xfffffff007e4eb98`, `3354` words). Existing `boot-kernel.json` (`744` records) plus concurrent Round 4 resolvers occupy:

| Resolver | Words (inclusive) | Count |
| --- | --- | --- |
| `KernelHybridSysctlResolver` | `64..108` | `45` |
| `KernelHybridIOMFBResolver` | `256..274` | `19` |
| `KernelHybridHIDEventResolver` | `512..680` | `169` |
| `KernelHybridIOGPUResolver` | `1024..1064` | `41` |
| `KernelHybridPrivGrantResolver` | `1536..1656` | `121` |
| `KernelHybridWorkloopFlagResolver` | `1792..1819` | `28` (Round 4 Track 6) |
| `KernelHybridIOSurfaceResolver` | `2048..2127` | `80` (Round 4 Track 5) |
| **`KernelHybridBatteryPackResolver`** | **`2304..2386`** | **`83`** (`headSlackWords = 2304`, `tailReserveWords = 896`) |
| `KernelExecSetuidResolver` | `3279..3353` | `75` |

> **Note:** `KernelHybridBatteryPackResolver` initially targeted `headSlackWords = 2048`, then moved to `headSlackWords = 2304`, `tailReserveWords = 896` after discovering Track 5's `KernelHybridIOSurfaceResolver` also claimed `2048`. Words `2387..3278` (`892` words) remain free.

### 4.2 Three Semantic Hooks (in `com.apple.driver.AppleSmartBatteryManagerEmbedded`)

1. **`AppleSmartBattery` `OSMetaClass` constructor (`kernel.hybrid-battery-pack.asb-metaclass-ctor`):**
   - Because `AppleSmartBatteryManagerEmbedded.__DATA` has `0` bytes of slack before `AppleSmartIO2`, the `0x28`-byte `OSMetaClass` for `"AppleSmartBatteryPack"` is dynamically allocated via the kext's own `OSObject::operator new(kalloc_type_view, 0x28)` (verifying the zone element size is `>= 0x28`; falls back cleanly to the original superclass if allocation returns `NULL`).
   - Zeroes the `0x28` bytes, constructs `OSMetaClass(packMeta, "AppleSmartBatteryPack", IOPMPowerSource::gMetaClass, asbClassSize)`, and passes `packMeta` as `AppleSmartBattery`'s `superClassLink`.
   - `IOServiceMatching("AppleSmartBatteryPack")` and `IOObjectConformsTo(..., "AppleSmartBatteryPack")` now match `AppleSmartBattery`, while `getClassName()` remains `"AppleSmartBattery"` and existing `AppleSmartBattery` / `IOPMPowerSource` matching is preserved.
2. **`AppleSmartBattery::start` (`kernel.hybrid-battery-pack.asb-start-id`):**
   - Hooks immediately after `super::start` returns non-zero (displacing `STRH WZR, [X19, #imm]`).
   - Calls `IORegistryEntry::setProperty("ID", 0, 32)` via vtable slot `+0xe0` (PAC discriminator `0x13f6`, vtable auth `0xcda1`), saving/restoring `fp`/`lr`, executes the displaced `STRH`, and returns.
3. **`AppleBatteryAuth::start` (`kernel.hybrid-battery-pack.aba-start-packindex`):**
   - Hooks the `LDR X16, [X19]` immediately before `registerService(0)` (vtable slot `+0x2a0`, PAC discriminator `0x7d59`).
   - Calls `IORegistryEntry::setProperty("PackIndex", 0, 32)` via vtable slot `+0xe0` (`0x13f6`), saving/restoring `fp`/`lr`, executes the displaced `LDR`, and resumes into `registerService(0)`.

### 4.3 Deliberate Non-Changes & Safety Guards

- **Authenticity / FDR state is NOT spoofed:** `TrustedBatteryEnabled`, `FdrValidationStatus`, `isTrusted`, and `isTrustedForUI` remain completely untouched. `powerd` honestly computes `serviceState = 12` (`0x400004`) when `isTrustedForUI == No`.
- **Fail-closed discovery:** Zero hardcoded offsets; requires unique fileset entry, unique class cstrings, unique `OSMetaClass` ctors, unique `kalloc_type_view` size `>= 0x28`, unique `start` hook sites, and all-or-nothing clean vs already-patched state consistency.
- **`isPotentialCaveBranch` precision:** Requires the exact 7-word `shim_meta` prologue rather than matching `pacibsp` alone (prevents false positives on clean `OSMetaClass::OSMetaClass`).

## 5. Required Shared-File Wiring (Not Edited by Track 4)

Per Track 4 ownership boundaries, none of the shared files below were modified. Exact snippets for coordinator integration:

1. **`Sources/Liter8Core/Resolvers/Kernel/KernelPlanResolvers.swift`** (in `KernelBootHybridSEPResolver.resolve(in:)`, after `KernelHybridPrivGrantResolver`):
   ```swift
            + KernelHybridPrivGrantResolver().resolve(in: image)
            + KernelHybridBatteryPackResolver().resolve(in: image)
   ```
2. **`Sources/Liter8CLI/Support.swift`**:
   - In `resolverGroups["kernel"]` (after `"hybrid-priv-grant"`):
     ```swift
        "hybrid-battery-pack": KernelHybridBatteryPackResolver.name,
     ```
   - In `resolveRecords(named:in:options:)` (after `KernelHybridPrivGrantResolver.name`):
     ```swift
    case KernelHybridBatteryPackResolver.name:
        try options.requireNoTuning(resolver: name)
        return try KernelHybridBatteryPackResolver().resolve(in: image)
     ```
3. **`Sources/Liter8CLI/PatchCommands.swift`** (line 30, `componentDiscussion` under `kernel`):
   ```text
              hybrid-skywalk-schema, hybrid-priv-grant, hybrid-battery-pack,
   ```

## 6. Verification & Current Test Status

- **Static / disassembly verification (completed):**
  - `KC22` vs `KC24` pack string diff verified.
  - `24B156` `powerd` (`0x100045690..0x1000456ac`, `0x10004e0c0..0x10004e148`, `0x10004e614`, `0x10004ecd4`) and `BatteryUsageUI` (`0x203f0..0x20434`) disassembled directly with `otool -tV`.
  - All 6 `Preferences-2026-12-19-13*.ips` logs and `boot-kernel.json` cave layout verified via Python.
  - `boot590_syslog.txt`, `boot744_syslog.txt`, and live `ioreg` excerpts verified.
- **Swift unit & exact-build fixture tests (`swift test --scratch-path /tmp/liter8-build-track4 --filter KernelHybridBatteryPackResolverTests`, `EXIT=0`, 4 executed, 0 failed, 0 skipped, 0.165s):**
  - `testSyntheticResolvesAppliesAndReResolvesIdempotently` — passed (`0.003s`)
  - `testFailsClosedOnMissingKextDuplicateStringAndSmallKallocView` — passed (`0.004s`)
  - `testFailsClosedOnPartialPatchAndCorruptedCave` — passed (`0.003s`)
  - `testReal22H390Kernelcache` — passed (`0.155s`): resolved `86` unique records on `22H390` `kernelcache.release.iPhone11,2_4_6`, applied cleanly with `GuardedPatchApplier`, re-resolved identically (`alreadyApplied`), and confirmed zero overlap with all `744` existing `boot-kernel.json` records.
  - Also cross-checked emitted instruction encodings against `KC22` disassembly at `0xfffffff009482cb0..0xfffffff009482cec`, `0xfffffff009482e1c..0xfffffff009482e58`, `0xfffffff009482528..0xfffffff00948256c`, and `0xfffffff00949dc40..0xfffffff00949dc6c` (caller-saved register liveness, `pacibsp`/`retab`, `0x13f6`/`0x7d59`/`0xcda1` PAC discriminators, and `ldr x8, [x16, #0xe0]!` = `0xF84E_0E08`).

## 7. Hardware-Unverified Items & Smallest Discriminating Boot Test

None of the following have been verified on hardware yet:

1. **Boot safety of dynamic `OSMetaClass` insertion on `KC22`:** Inserting a heap-allocated `0x28`-byte `OSMetaClass` (`"AppleSmartBatteryPack"`) between `AppleSmartBattery` and `IOPMPowerSource` inside `mod_init_func` executes before `IOKit` matching completes. Watch for any panic in `OSMetaClass::postModLoad`, `kalloc_type_view` (`0xe8` zone) allocation, `AppleSmartBattery::start`, or `AppleBatteryAuth::start` on first boot.
2. **Live `ioreg` verification:** After booting a kernel built with `kernel-hybrid-battery-pack`, verify `ioreg` shows `AppleSmartBattery` conforming to `AppleSmartBatteryPack` with `"ID" = 0`, and `AppleBatteryAuth` with `"PackIndex" = 0` (and `getClassName()` still `"AppleSmartBattery"`).
3. **`powerd` / `dasd` syslog verification:** Confirm `idevicesyslog` shows no `"Pack entry not found"`, no `status=0xe00002f0`, no `dasd` `"No match for AppleSmartBatteryPack IOService"`, and `powerd` reports `serviceState=12`, `serviceFlags=0x400004`, and `ncc` around `67` (for this battery's `2111 / 3156`).
4. **UI verification (`Battery Health`):** Open `Settings -> Battery -> Battery Health` and confirm the endless spinner exits (showing real capacity and/or unverified-battery messaging consistent with `isTrustedForUI = No`).
5. **UI verification (`iPhone Storage`):** After Track 1's Skywalk fix lands and `geod` stays running, open `Settings -> General -> iPhone Storage` and confirm `StorageSettingsUI` finishes loading without a `0x8BADF00D` hang in `MSPStorageTipsManager` / `spaceattributiond` / `deleted`.
6. **Non-hybrid `boot-sep` check:** Confirm `boot-sep` remains exactly `274` records on `22H390` after coordinator wiring.
