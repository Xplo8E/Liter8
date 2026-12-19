# Hybrid iOS 27.2.1 (`24B156`) on `22H390` (`iPhone11,6` / `d331pap`) — Round 4 Track 3: SpringBoard Safe Mode, Wallpaper/Poster Customization & Language Change

Date: 2026-12-19  
Target: `iPhone11,6` (`d331pap`, A12) booting `24B156` (iOS 27.2.1) userland on `22H390` (iOS 18.7.12) kernel (`744`-record `boot-hybrid-sep` plan in `work-d331pap-hybrid27/patch-records/boot-kernel.json`: `590` Round 3 records + `kernel.hybrid-priv-grant: 122` + `kernel.hybrid-skywalk-schema: 32`)  
Track: `sb-poster-lang` (Track 3)  
Status: **NO new code patch emitted (non-hybrid `boot-sep` unchanged).** Evidence across all `443` pulled files (`196` from the current `13:29` `744`-record boot) attributes the current `SpringBoard` Safe Mode crash, the `WeatherPoster` `10.0s` `0x8badf00d` hang, the `Preferences`/`Bridge`/`Photos` watchdog stalls, and the dominant `languageassetd`/IdMS dependencies during language changes to the active **Skywalk `os_channel_init_ring` crash storm (`180 / 196` = `91.8%` of `13*` logs, owned by Track 1 `@net-skywalk-crash`)**. Two separate `AegirPoster` `EXC_BAD_ACCESS` crashes (`134444`, `134449`) with `0x1`-corrupted pointers inside `+[CLKUIMetalResourceManager sharedCommandQueue]` (`AGXMetalA12`) remain **unresolved** (no deterministic root cause or speculative patch emitted).

---

## Executive Summary

| Symptom | Primary Evidence on `744`-Record Boot (`13:29+`) | Owning Root Cause | Status |
| --- | --- | --- | --- |
| 1. `SpringBoard` intermittently crashes into Safe Mode | `SpringBoard-2026-12-19-133522.000.ips`: `EXC_BREAKPOINT` / `SIGTRAP` at `libsystem_kernel.dylib:os_channel_init_ring + 264` (`Metadata subtype unknown`, `Abort Cause 1`) on `com.apple.network.connections` with `MobileSafety.dylib` loaded. | **Skywalk ring metadata ABI mismatch** (Track 1 `@net-skywalk-crash`; board #8 confirms `148x` `+264` + `32x` `+228`). | Root-caused; **no duplicate patch emitted** (Track 1 owns `KernelHybridSkywalkSchemaResolver.swift`). |
| 2. Wallpaper customization stuck / Finish unresponsive | `13:44:42..13:44:59`: `33` `*Poster*` processes spawned concurrently; `WeatherPoster` (`1403`, `1409`, `1414`) hit `10.00s` `scene-create` `0x8badf00d` watchdogs blocked in `GeoServices` -> `XPCSession.sendSync` (`geod` dead after `11x` `os_channel_init_ring + 264`); `PosterBoard[1161]` blocked on `CHSChronoServicesConnection _subscribeToExtensions`, `PRUpdatingService updateDescriptors:sessionInfo:completion:`, and `RBSTerminateRequest`; **`AegirPoster` (`1400`, `1410`) crashed `2/6` times with distinct pointer corruptions (`0xcb6e56401` in `CFPrefs`, `[0xd58024838] = 0x1` in `IOGPUMetalSuballocatorAllocate + 448`) inside `AGXMetalA12` `sharedCommandQueue`.** | **Two factors:** (a) `WeatherPoster` / `PosterBoard` stall is secondary to **`geod` dying on Skywalk** (Track 1); (b) `AegirPoster` `134444`/`134449` pointer corruption is a **separate P1 unresolved defect** (alongside `Discord-133753` `0x0100000006d0a1c9`). | `WeatherPoster` root-caused (Track 1); `AegirPoster` **open / unpatched** (needs targeted repro with malloc debug). |
| 3. System language change stalls / takes excessively long | `0` `localizationswitcherd-*.ips` and `0` `languageassetd-*.ips` exist; both (`pid 261`, `pid 274`) were alive and idle in `WeatherPoster-134454.ips`, and `localizationswitcherd` answered `preferredLanguagesForBundleIDs:reply:` in `25 ms` at `13:29:27`. Disassembly shows `InternationalSettings` triggers `languageassetd` (`queryMetaDataSync`, hardcoded `30s` timeout against `mobileassetd`, which crashed `4x` on Skywalk), `AFSettingsConnection` (Siri), `setLanguagesToIdMS` (`akd`/`appleaccountd` crashed `2x` each), and `SBSRelaunchAction`, while `Preferences` hangs in `CoreBluetooth -[CBXpcConnection _sendBarrier]` (`bluetoothd` crashed `16x` on Skywalk), `GeoServices`, `AAURLConfiguration`, and `PKInAppPaymentService`. | **Skywalk-dependent XPC stalls + `30s` `languageassetd` timeout** are consistent with the symptom; **no live language-change stackshot/syslog was captured** (SSH `root@127.0.0.1:2222` returned `Permission denied`). | **No localization-specific defect proven**; re-test after Track 1 Skywalk fix. |

---

## 1. Crash Corpus Inventory (`443` Pulled Files, `440` `.ips`)

| Process | Total `.ips` | `13*` (`744`-record boot) | Prior Boots (`05*..11*`, `2026-12-17`) |
| --- | ---: | ---: | --- |
| `SpringBoard` | `4` (`3` crashes + `1` `2026-12-17` `diskwrites_resource`) | `1` (`133522.000`) | `2` (`103103`, `103644`) + `1` resource log |
| `PosterBoard` | `0` | `0` | `0` |
| `WeatherPoster` | `3` | `3` (`134454`, `134459.000`, `134459`) | `0` |
| `AegirPoster` | `2` | `2` (`134444`, `134449`) | `0` |
| `localizationswitcherd` | `0` | `0` | `0` |
| `languageassetd` | `0` | `0` | `0` |
| `chronod` | `24` | `0` | `6x` `bug=509` placeholder watchdog (`054349..065725`); `18x` `SIGABRT` `QuartzCore:query_displays()` (`095316..112247`) |
| `backboardd` | `17` | `0` | `17x` `SIGSEGV` `_platform_memset` (`0x40000`) <- `AGXMetalA12` <- `CA::OGL::MetalContext::warmup_shaders` (`095259..101550.0002`) |

### `13*` (`744`-Record Boot, `196` `.ips` Files) Breakdown

- **`180 / 196` (`91.8%`)**: `EXC_BREAKPOINT` / `SIGTRAP` in `libsystem_kernel.dylib:os_channel_init_ring`:
  - `148x` at `+264` (`Metadata subtype unknown`, `Abort Cause 1`) — includes `SpringBoard-133522.000`, `geod` (`11x`), `mDNSResponder` (`11x`), `remoted` (`16x`), `apsd` (`12x`), `cloudd` (`10x`), `networkserviceproxy` (`17x`), `mobileassetd` (`4x`), `akd` (`2x`), `appleaccountd` (`2x`), `passd` (`1x`), `Discord-133802.000`, `Weather` (`2x`), `WeatherWidget` (`9x`), `StocksWidget` (`1x`).
  - `32x` at `+228` (`Metadata type unknown`) — `bluetoothd` (`16x`) and `identityservicesd` (`16x`).
- **`16 / 196` non-`os_channel_init_ring`**:
  - `11x` `0x8badf00d` watchdogs (`WeatherPoster` `3x`, `Preferences` `6x`, `Bridge` `1x`, `Photos` `1x`).
  - `3x` `EXC_BAD_ACCESS` / `SIGSEGV` (`AegirPoster-134444`, `AegirPoster-134449`, `Discord-133753`).
  - `1x` `locationd-133922` (`EXC_BREAKPOINT` in `libdispatch`, Track 6).
  - `1x` `ResetCounter-132908` (non-JSON boot marker).

Note: `boot-kernel.json` (`744` records) adds `kernel.hybrid-priv-grant: 122` and `kernel.hybrid-skywalk-schema: 32` on top of the Round 3 `590`-record plan.

---

## 2. Symptom 1: `SpringBoard` Intermittent Safe Mode

### 2.1 Current Boot (`744`-Record Boot): `SpringBoard-2026-12-19-133522.000.ips`

- PID `364` (launched `13:29:27.8300`, crashed `13:35:20.6373`, `uptime=440s`).
- Exception: `EXC_BREAKPOINT` / `SIGTRAP`, `pc = 0x23cf9e6e4` (`libsystem_kernel.dylib + 0xe6e4`, `os_channel_init_ring + 264`), `esr = 0xf2000001`.
- ASI: `libsystem_kernel.dylib: ["Metadata subtype unknown", "Abort Cause 1"]`.
- Call stack (`thread #18`, queue `com.apple.network.connections`):
  `os_channel_init_ring + 264` <- `os_channel_create_extended + 1288` <- `nw_channel_create_with_attributes` <- `nw_endpoint_flow_attach_channel_protocol` <- `nw_endpoint_flow_setup_channel` <- `nw_endpoint_resolver_start_next_child`.
- `usedImages` confirms `/private/var/containers/Bundle/Application/.jbroot-E8CAE29F5E2392B0/usr/lib/ellekit/MobileSafety.dylib` is injected into `SpringBoard`. When `SIGTRAP` fires inside `SpringBoard`, `MobileSafety` transitions `SpringBoard` into Safe Mode; restarting `SpringBoard` returns to normal mode until `SpringBoard` next creates a Skywalk network channel.
- Track 1 (`@net-skywalk-crash`) owns `KernelHybridSkywalkSchemaResolver.swift` (and board #8 from Track 6 specifically flags `csm_md_type` at `+0x150` and `csm_md_subtype` at `+0x154`). No duplicate kernel patch is authored here.

### 2.2 Prior-Boot `SpringBoard` Crashes (Not Seen on `744`-Record Boot)

1. **`SpringBoard-2026-12-19-103103.ips`** (PID `422`): `EXC_CRASH` / `SIGSEGV` *already inside Safe Mode* (`MobileSafety.dylib SpringBoard2.applicationDidFinishLaunching(_:)` -> `-[SBTelephonyManager _updateState]` -> `-[STTelephonyStateProvider subscriptionInfoForSlot:]` -> `dispatch_sync_f_slow` -> `kevent_id`), matching the Round 3 Track 2 `CommCenter` deadlock.
2. **`SpringBoard-2026-12-19-103644.ips`** (PID `1046`): `EXC_CRASH` / `SIGABRT` on `com.apple.CoreMotion.CMWakeGesturePhonePrivateQueue` at `CoreMotion + 0xc1b9c` (return address of `bl ___assert_rtn` at `0x1a8807b98` inside `+[CMWakeGestureManager toPropertyC:]`, `CMWakeGesturePhone.mm:591`, assertion `"false"` when `w2 >= 0xc`). Caller `func_1a877fc78 + 1432` (`0x1a878020c`) passes `[sp, #0x18]` into selector stub `0x1b00148d0`. Occurred once in a prior boot and has not recurred on the `11:22` or `13:29` boots. Left unpatched; watch for recurrence after Skywalk is fixed.

---

## 3. Symptom 2: Wallpaper Customization Stuck / Finish Unresponsive

### 3.1 Exact Timeline (`13:44:42..13:44:59`)

| Timestamp | Event | Exact Evidence |
| --- | --- | --- |
| `13:44:42.617` | `AegirPoster[1400]` launched | Crashed at `13:44:43.482` (`AegirPoster-2026-12-19-134444.ips`, `EXC_BAD_ACCESS` / `SIGSEGV`). |
| `13:44:46.511` | `WeatherPoster[1409]` launched | Hung `10s` in `GeoServices` -> killed at `13:44:58.312` (`WeatherPoster-2026-12-19-134459.ips`). |
| `13:44:46.545` | `AegirPoster[1410]` launched | Crashed at `13:44:47.849` (`AegirPoster-2026-12-19-134449.ips`, `EXC_BAD_ACCESS` / `SIGSEGV`). |
| `13:44:54.376` | `WeatherPoster[1403]` watchdog (`bug=509`) | `10.00s` `scene-create` `0x8badf00d` stackshot (`WeatherPoster-2026-12-19-134454.ips`). |
| `13:44:58.312` | `WeatherPoster[1414]` killed (`134459.000.ips`) | Same `10.00s` `scene-create` `0x8badf00d` in `GeoServices` -> `XPCSession.sendSync`. |

### 3.2 Factor A — `WeatherPoster` & `PosterBoard` Blocked on Dead `geod` (Track 1 Skywalk)

- In `WeatherPoster-2026-12-19-134454.ips` stackshot:
  - `33` `*Poster*` processes were running simultaneously (`MercuryPosterExtension: 6`, `EmojiPosterExtension: 4`, `WeatherPoster: 4`, `AegirPoster: 4`, `PhotosPosterProvider: 3`, `GradientPosterExtension: 2`, `PosterBoard: 1`, `CollectionsPoster: 1`, `Unity2025Poster: 1`, `PridePosterExtension: 1`, `InfographPoster: 1`, `UnityPoster: 1`, `AmbientPhotoFramePosterProvider: 1`, `ExtragalacticPoster: 1`, `ClockPosterExtension: 1`, `KaleidoscopePoster: 1`).
  - `geod` is **not running** (`11x` `os_channel_init_ring + 264` crashes); `bluetoothd` is **not running** (`16x` `os_channel_init_ring + 228` crashes); `mobileassetd` is running (restarted between `4x` crashes).
  - All three failing `WeatherPoster` instances (`1403`, `1409`, `1414`) are blocked on `com.apple.UIKit.UISceneClassBasedComponentAccess` in:
    `mach_msg2_trap` <- `xpc_connection_send_message_with_reply_sync` <- `xpc_session_send_message_with_reply_sync` <- `XPCSession.sendSync(message:)` <- `GeoServices` (`GEOConfigGetDictionary` <- `+[_GEOCountryConfigurationInfo get]` <- `-[GEOCountryConfiguration init]`).
  - `PosterBoard[1161]` has three threads blocked on synchronous IPC:
    - `tid=36886` (`com.apple.chronoservices.CHSChronoServicesConnection`): `-[CHSChronoServicesConnection _subscribeToExtensions]` (waiting on `chronod[1155]`, whose `tid=40818` is active in `ChronoCore.FileReaper.internal`).
    - `tid=40568`: `-[PRUpdatingService updateDescriptors:sessionInfo:completion:]` (`PBFPosterExtensionReloadDescriptorsOperation`, waiting on poster extensions).
    - `tid=40630` (`com.apple.frontboard.process.user-initiated`): `-[RBSTerminateRequest execute:error:]` (`-[FBProcess _lock_consumeLock_executeTerminationRequest]`).
- `WeatherPoster` timeouts and `PosterBoard` descriptor-update contention directly match an unresponsive customization / Finish flow while `geod` is dead.

### 3.3 Factor B — Unresolved P1 `AegirPoster` Pointer Corruption (`134444`, `134449`)

Two of the six `AegirPoster` processes (`1400`, `1410`; `1383`, `1405`, `1411`, `1415` stayed alive in `UIApplicationMain`) crashed on the main thread within `0.86–1.30s` of launch inside `+[CLKUIMetalResourceManager sharedCommandQueue]` (`0x25be04390`, `AGXMetalA12` UUID `75e1c62c-dec3-319d-b221-85f6dd9014a9`):

1. **`AegirPoster-2026-12-19-134444.ips`** (`PID 1400`, `0.865s` after launch):
   - Fault: `EXC_BAD_ACCESS` / `SIGSEGV` at `0x0020005f81ee1728` in `libobjcMsgSend.dylib:objc_msgSend + 32` (`0x188000820`: `ldr x11, [x16, #0x10]` after `autda x16, x10`).
   - Registers: **`x0 = x2 = x3 = x19 = 0xcb6e56401`** (odd, 1-byte misaligned heap address; valid heap pointers in neighboring registers are `0xcb6e0c7f0`, `0xcb8829f98`, `0xcb8cc26c0`), `x1 = 0x1f6531398` (selector `"hash"`), `x14 = 0x8c01315f81ee171e`.
   - Stack: `objc_msgSend` <- `-[__NSDictionaryM objectForKey:] + 108` (`0x180621d74`) <- `-[NSMutableDictionary __addObject:forKey:]` <- `-[__NSDictionaryM __apply:context:]` <- `___CFPrefsDeliverPendingKVONotificationsGuts_block_invoke + 288` (`0x1806c52e0`) <- `_CFXPreferencesRegisterDefaultValues` <- `Metal ____ZL16initFailureModesv_block_invoke + 236` (`0x1a5b463ac`) <- `-[_MTLCommandQueue initWithDevice:descriptor:]` <- `AGXMetalA12 + 0x60dfc` / `+ 0x77f90` <- `+[CLKUIMetalResourceManager sharedCommandQueue]`.
2. **`AegirPoster-2026-12-19-134449.ips`** (`PID 1410`, `1.304s` after launch):
   - Fault: `EXC_BAD_ACCESS` / `SIGSEGV` at `0x1d` (`x8 + 0x1c`) in `IOGPU:IOGPUMetalSuballocatorAllocate + 448` (`0x20d73aab0`: `ldr w10, [x8, #0x1c]`).
   - Disassembly of `_IOGPUMetalSuballocatorCreate` (`0x20d73e9d8..0x20d73eac8`) confirms it allocates `0xb08` bytes (`32 * 0x58 + 8`) and zeroes `heap[i].tree.__pair1_.__value_.__left_` at `[x20 + 0x38]`.
   - At crash time, `x20 = 0xd58024800` (`_os_unfair_lock` at `x0 = 0xd58024850`), `x19 = 0xd58024838` (`+0x38`), and `ldr x8, [x19, #0x38]!` loaded **`x8 = 0x1`** instead of `NULL` or a tree-node pointer.
   - Stack: `IOGPUMetalSuballocatorAllocate + 448` <- `-[IOGPUMetalDevice allocBufferSubDataWithLength:options:alignment:heapIndex:bufferIndex:bufferOffset:parentAddress:parentLength:]` <- `AGXMetalA12 + 0xd998` -> `+ 0xdab8` -> `+ 0xdaf0` -> `+ 0xd728` -> `+ 0x1bacc` -> `+ 0x780fc` (`dispatch_once` at `+ 0x78088`) -> `+ 0x77f9c` <- `+[CLKUIMetalResourceManager sharedCommandQueue]`.
3. **Related `13*` pointer-corruption crash:** `Discord-2026-12-19-133753.ips` (`EXC_BAD_ACCESS` in `libswiftCore.dylib:swift_getObjCClassFromObject` with `x0 = 0x0100000006d0a1c9`, `x2 = 0x6d08ed950`, inside `-[UITraitCollection encodeWithCoder:]` -> `UIKitCore + 0x6977a4`).

### 3.4 Checks Ruled Out for `AegirPoster`

- **`device/filesfix/l8files.m`:** Loaded via `Bundles` filter, but `l8files_init()` returns immediately unless `l8files_is_allowed_process()` matches (`lines 220-270`), which does not include `AegirPoster`.
- **`device/hybrid27fix/l8hybrid27.c`:** Only interposes `sysctlbyname` (`hw.jetsam_properties_product_type`, `hw.mempath`), `IOMobileFramebuffer` selector `5`, and `AppleKeyStore` selector `12`.
- **`KernelHybridIOGPUResolver.swift` `s_new_resource` epilogue shift:** Cross-checked against `24B156` `_IOGPUResourceCreate` (`0x20d73655c..0x20d736708`). The backward byte-copy loop (`[0x18..outSize-9]` -> `[0x20..outSize-1]`, zeroing `[0x18..0x1f]`) matches `_IOGPUResourceCreate`'s exact layout (`+0x08 -> +0x18`, `+0x10 -> +0x48`, `+0x18 -> +0x70`, `+0x24 -> +0x30`, `+0x28 -> +0x28`, `+0x38..+0x47 -> +0x58..+0x67`, `+0x48 -> +0x68`, `+0x50 -> +0x40`, `+0x58.. -> +0x78..`). Also, `_IOGPUResourceCreate` allocates its output buffer on the stack (`sub x21, x8, x9`), not the `malloc` heap.
- **DSC `.01` VA-mask patch:** Verified staged `work-d331pap-hybrid27/hybrid-bundle/preboot-stage/Cryptexes/OS/System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64e.01` word at `0x5244` is `0x927d8211` (patched `0x1F60`, matching `.01.a12`).
- **`AGXMetalA12` selector targets:** `0x479fc0`, `0x47a728`, `0x47a870`, `0x47a880`, `0x47a898` resolve cleanly to `allocBufferSubDataWithLength:...`, `initUntrackedInternalBufferWithDevice:length:options:`, and the three `initWithDevice:...` methods.
- **`boot744_syslog.txt` `QuartzCore` pipeline misses:** `34` `<Fault>: Metal failed to load render/compute pipeline` lines match Round 3 Track 3's known P2 `QuartzCore/default.metallib` missing `g11p` slice (`MTLCompilerService` JIT-compiles from AIR). Neither `AegirPoster` crash had reached shader compilation.

No speculative fix is emitted because the exact writer that flipped `0xcb6e56400 -> 0xcb6e56401` and wrote `0x1` into `0xd58024838` has not been caught. Note that `22H390` `AGXMetalA12` + `24B156` `IOGPU` / `Metal` / `CoreFoundation` heap behavior during `AegirPoster` startup should be tested under `MallocScribble` / `MallocGuardEdges` once SSH access and Track 1 are restored.

---

## 4. Symptom 3: System Language Change Takes Excessively Long / Stalls

- **No crash logs exist** for `localizationswitcherd` (`0`) or `languageassetd` (`0`) across all `443` pulled files.
- In `WeatherPoster-2026-12-19-134454.ips`, both `localizationswitcherd[261]` (`__sigsuspend_nocancel` idle) and `languageassetd[274]` (`mach_msg2_trap` idle) were alive and idle.
- In `/tmp/boot744_syslog.txt` (`13:29:21..13:29:28`), `localizationswitcherd[261]` completed `preferredLanguagesForBundleIDs:reply:` cleanly in `25 ms` (`13:29:27.026330` -> `13:29:27.051356`).
- **Static disassembly of `24B156` OS volume binaries (`/private/tmp/mnt-track4-os`):**
  1. `/System/Library/PreferenceBundles/InternationalSettings.bundle/InternationalSettings`:
     - `0x1065c..0x10740`: posts Darwin notifications `AppleLanguagePreferencesChangedNotification`, `AppleKeyboardsPreferencesChangedNotification`, and `com.apple.language.changed`, then constructs `SBSRelaunchAction` (`reason = "Language Change"`, `options = 6`, `targetURL = "prefs:root=General&path=INTERNATIONAL"`).
     - `0xe9b0..0xea14`: invokes `AFSettingsConnection` (Siri language update) and references `com.apple.InternationalSettings.setLanguagesToIdMS` (`com.apple.idms.config.Language`).
  2. `/usr/libexec/languageassetd`:
     - Subscribes via `com.apple.notifyd.matching` to `AppleLanguagePreferencesChangedNotification` and runs `queryMetaDataSync` / `startCatalogDownload:` against `MobileAsset`, carrying the string **`"Asset query timed out after 30 seconds"`**.
     - `mobileassetd` crashed `4x` in `boot744` on `os_channel_init_ring + 264`.
  3. `/System/Library/PrivateFrameworks/IntlPreferences.framework/Support/localizationswitcherd`:
     - Imports `IntelligencePlatform.LanguageView` (`Megadome`), `FrontBoardServices`, and `CoreFollowUp` (`com.apple.IntlPreferences.events` / `com.apple.IntlPreferences.analytics`).
- **Related `Preferences` stalls in `13*` (`744`-record boot):**
  - `Preferences-134328`, `134548`, `134705` (plus `Bridge-134340`): main thread blocked in `CoreBluetooth -[CBXpcConnection _sendBarrier]` during `_applicationDidEnterBackground` / `process-exit` (`bluetoothd` crashed `16x` on `os_channel_init_ring + 228`).
  - `Preferences-134059`: blocked in `GeoServices GEOConfigGetDictionary` (`geod` dead).
  - `Preferences-133353`: blocked in `AAURLConfiguration _urlConfigurationWithError:`.
  - `Preferences-133038`: blocked in `PKInAppPaymentService secureElementStatus:` (`passd` crashed on `os_channel_init_ring + 264`).
  - `Photos-134731`: blocked in `GeoServices` (`__ulock_wait2` / `_os_unfair_lock_lock_slow`).

Because `akd` (`2x`), `appleaccountd` (`2x`), `mobileassetd` (`4x`), `geod` (`11x`), `bluetoothd` (`16x`), `passd` (`1x`), `mDNSResponder` (`11x`), and `SpringBoard` (`1x`) all hit Track 1's Skywalk crash during `13:29..13:57`, a language change triggers multiple stalled XPC/network timeouts (including `languageassetd`'s `30s` asset query timeout and `Preferences`'s `CoreBluetooth` exit barrier). **No live language-change syslog or stackshot was captured**, so whether any non-Skywalk delay remains in `localizationswitcherd` or `SBSRelaunchAction` is **unverified**.

---

## 5. Files Created / Modified & Shared Wiring

- **Created:** `docs/research/2026-12-19-hybrid27-round4-springboard-ui.md` (this report).
- **Modified:** None. No Swift resolver, test, script, or shared wiring file was edited. Non-hybrid `boot-sep` (`274` records on `22H390`) is untouched.
- **Shared-file wiring needed:** None.

---

## 6. Verification Status & Smallest Discriminating Next Tests

### Verified (Offline Host Analysis)
- Parsed all `443` files (`440` `.ips`) under `device_dump/ips_all`, verified exact `13*` (`196` files) breakdown (`180` `os_channel_init_ring` + `16` other).
- Symbolized stackshot/crash frames for `SpringBoard`, `PosterBoard`, `WeatherPoster`, `AegirPoster`, `Preferences`, `Bridge`, `Photos`, `Discord`, `chronod`, `backboardd`, and `languageassetd` against `24B156` DSC (`07ef4a9a-c939-3bec-a8a7-0b100fe5813f`).
- Disassembled `24B156` `_IOGPUMetalSuballocatorCreate`, `_IOGPUMetalSuballocatorAllocate`, `_IOGPUResourceCreate`, `_IOGPUCommandQueueCreate`, `Metal initFailureModes`, `CoreFoundation` `___CFPrefsDeliverPendingKVONotificationsGuts_block_invoke`, `libobjcMsgSend`, `ClockKitUI +[CLKUIMetalResourceManager sharedCommandQueue]`, `CoreMotion +[CMWakeGestureManager toPropertyC:]`, and `InternationalSettings` (`0x1065c..0x10740`, `0xe9b0..0xea14`).
- Scanned `/tmp/boot744_syslog.txt` (`93,965` lines, `13:29:21..13:29:28`).
- Checked staged `.01` DSC VA-mask patch (`0x5244` == `0x927d8211`) and `l8files.m` / `l8hybrid27.c` / `KernelHybridIOGPUResolver.swift`.
- No code changed; `swift build` / `swift test --scratch-path /tmp/liter8-build-track3` were not run (`N/A`).

### Blocked / Unverified
- **Live SSH inspection blocked:** `sshpass -p alpine ssh ... -p 2222 root@127.0.0.1` returned `Permission denied (publickey,password)` (single probe; not retried to avoid lockout/spam). Post-`13:58` CrashReporter files, live `.GlobalPreferences.plist`, and live `ps` state could not be read.
- **`AegirPoster` `134444`/`134449` pointer corruption (`0xcb6e56401`, `[0xd58024838] = 0x1`)** and **`Discord-133753` (`0x0100000006d0a1c9`)** remain unresolved.
- **Language-change execution** and **Wallpaper Finish button** after Track 1 fixes remain unverified on hardware.

### Smallest Discriminating Next Tests (After Track 1 Skywalk Fix + Restored SSH)
1. **SpringBoard Safe Mode:** Confirm `SpringBoard` stays up across Wi-Fi/network activity with zero `os_channel_init_ring` crashes (and watch for any `CoreMotion toPropertyC:` `SIGABRT`).
2. **Wallpaper Customization & `AegirPoster`:** Open Wallpaper gallery/editor with `idevicesyslog` recording; confirm `WeatherPoster` completes `scene-create` with `geod` alive and test Finish. If `AegirPoster` still crashes in `sharedCommandQueue` (`CFPrefs` or `IOGPUMetalSuballocatorAllocate`), run `AegirPoster` / a minimal `NUNIAstronomyVistaView` or `CLKUIMetalResourceManager` probe with `MallocScribble=1 MallocGuardEdges=1` (and compare against stock `22H390` `AGXMetalA12` behavior) to catch the exact writer to `heap[0]+0x38` or the `CFPrefs` key.
3. **System Language Change:** Capture `idevicesyslog` filtered to `Preferences|localizationswitcherd|languageassetd|mobileassetd|SpringBoard|akd|assistantd` across a single language switch and record wall-clock latency for each phase (`CFPreferences` write -> `AppleLanguagePreferencesChangedNotification` -> `languageassetd` -> `SBSRelaunchAction`).
