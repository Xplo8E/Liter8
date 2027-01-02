# Hybrid27 Round 7 — Proactive Live System Audit

- **Date:** 2026-12-19
- **Agent:** `proactive-audit-r7`
- **Target:** `iPhone11,6` (`d331pap`), `24B156` (iOS 27.2.1) userland on `22H390` (iOS 18.7.12, `xnu-11417.140.69.706.66~1`) kernel/SEP
- **Active baseline:** **2,051-record** `boot-kernel.json` (`kern.boottime`: `Sat Dec 19 19:39:52 2026 +07`, uptime `2:56` at capture `22:36:07 +07`)
- **Round 6 comparison baseline:** [2026-12-19-hybrid27-round6-system-audit.md](file:///Users/tretrauit/Documents/code/Liter8/docs/research/2026-12-19-hybrid27-round6-system-audit.md) (1,339-record boot, `17:35:12`)
- **Scope:** Read-only live SSH (port `2262`), bounded 15 s unfiltered `idevicesyslog` (`28,183` lines / `26,637` parsed: `319` `<Error>`, **`0` `<Fault>`**, `4,635` `<Notice>`, `2,989` `<Info>`, `18,694` `<Debug>`), full inventory of `627` `.ips` files (`43` on the `19:39:52+` boot), `launchctl list` (`726` entries) and targeted `launchctl print`, `ioreg`, and static inspection of `device/launchdhook/lhook.c`, `device/localauthfix/l8_acmdaemon.m`, `device/filesfix/l8files.plist`, `device/personafix/l8persona.plist`, and commit `20a5795`. No source files were modified.

*(SSH caveat: Dropbear `dropbear_2016.74-JMods` began returning `Permission denied (publickey,password)` midway through the session after the initial telemetry pulls succeeded, so a few follow-up read-only checks — live `$JB/etc/lhook.deny`, `com.apple.ScreenTimeAgent` plist, `druid` live logs, and interactive feature probes — are explicitly marked unverified below.)*

---

## 1. Round 6 (1,339 Records) -> Round 7 (2,051 Records) Delta

| Metric / R6 Issue | Round 6 (`17:35` boot) | Round 7 (`19:39` boot) | Status |
| --- | --- | --- | --- |
| 15 s syslog lines / `<Error>` / `<Fault>` | `110,809` / `4,081` / `5` | `28,183` / **`319`** (`~210` from CLI tools) / **`0`** | **12.8x fewer errors, 0 faults** |
| `IOGPUMetalTexture argsSize=0x68` storm | `7` `.ips` (5 procs) | **`0` `.ips`** (`Games`, `Photos`, `videocodecd`, `Preferences` AVT all quiet) | **FIXED** (`kernel.hybrid-iogpu.shim`: 41 recs) |
| ANE/Espresso `status=-2` storm | `3,241` err / 15 s | **`0`** `ANECompilerService`/`aned` err / 15 s (`mediaanalysisd`: 2 CoreML + 2 MediaAnalysis) | **Largely cleared** (residual E5/encoding errors remain) |
| `PosterBoard` `MPSImage` crash-loop | `7` `.ips` | **`0` `.ips`** (`runs = 6`, last exit `OS_REASON_RUNNINGBOARD`) | Cleared on idle/this boot (unverified interactively) |
| `Measure` `ARKitCore` crash-loop | `3` `.ips` | **`0` `.ips`** | Quiet this boot (unverified interactively) |
| `iconservicesagent` `EXC_GUARD` transparent | `5` `.ips` | **`0` `.ips`** (note `com.apple.IconsCache/` still absent) | Quiet this boot |
| `WidgetRenderer_Default` RenderBox fault | `184.56 s` compile, `3` faults | **`0` err / `0` faults** (alive pid `2744`; `com.apple.RenderBox/` & `default.pipelinelib/` still absent) | Quiet this boot |
| `dasd` `VirtualTemperature unavailable` | `50` err / 15 s | **`0` err / 15 s** (`VirtualTemperature = 3150` present) | Quiet this boot (`bank[0]` still fires) |
| `powerd` `bank[0] not found (bankCount=1)` | `1` err / 15 s | **`1` err / 15 s** | **Still open** (`@powerd-cellular-daemons`) |
| `Preferences` `PSUICarrierSpaceManager` watchdog | `1` `.ips` | **`2` `.ips`** (`194406`, `195220`) | **Still open** (`@powerd-cellular-daemons`) |
| `gpsd` crash-loop (`exit 255`) | `runs = 15`, exit `255` | **`runs = 15`, exit `255`** (pid `2824`) | **Still open** |
| `chronod` `query_displays()` at boot+37s | `1` `.ips` (`+37 s`), `runs = 2` | **`1` `.ips`** (`+37 s`), `runs = 2` (pid `267`, exit `-6`) | **Still open** |
| `libxpc` `error 0xf` | `14` `<Notice>` / 15 s | **`10` `<Notice>` / 15 s** (`chronod`, `ckdiscretionaryd`, `cloudd`) | **Still open** |
| `Spotlight` / `assetsd` / `maild` / `bluetoothd` / `mDNSResponder` / `mapssyncd` / `backboardd` | `0` err / healthy | **`0` err / healthy** (`searchd` pid `203`, `maild` `417`, `bluetoothd` `103`, `mDNSResponder` `155`, `mapssyncd` `294`, `backboardd` `2723`) | **Healthy** |

*(Also recorded at boot: `ResetCounter-2026-12-19-194004.ips`, `Boot faults: wdog,reset_in1`, `Boot failure count: 1`, `Boot stage: 0x0`, `socId: 8020`, `socRevision: 11`.)*

---

## 2. Ranked Undiscovered / Unowned Bugs on the Live 2,051-Record Boot

*(Issues already owned by Round 7 peer tracks are separated in §3 rather than duplicated here.)*

| Rank | Severity | Bug / Subsystem | Primary Live Evidence (`19:39:52+` boot) | Status |
| ---: | --- | --- | --- | --- |
| 1 | **P1** | **`com.apple.GSSCred` `SIGTRAP` crash-loop (`25x`) — injected because `GSSCred` is in `kDefaultDeny`, not `kHardDeny`** | **25 `.ips` reports** (`19:40:33..22:23:19`), `launchctl`: `runs = 25`, `state = spawn scheduled`, `last terminating signal = Trace/BPT trap: 5` | **NEW (unowned)** |
| 2 | **P1** | **`Preferences` `EXC_BAD_ACCESS` / `Invalid Page` at `PC=0xc0ebf8000`, `FAR=0x2000000c0ebf8000` (open corruption class)** | `Preferences-2026-12-19-195402.ips` inside `-[NSConcreteMapTable setObject:forKey:]+112` <- `UIView _removeGeometryChangeObserver:` | **NEW reproducer** of R6 §2.5 (rules out Flutter/Discord-only) |
| 3 | **P1** | **`mediaanalysisd` `SIGABRT` OOM / unbounded `NSMutableData` growth in `PHAssetResourceRequest`** | `mediaanalysisd-2026-12-19-214944.ips`, `launchctl`: `2242 -6 com.apple.mediaanalysisd` (`runs = 2`) | **NEW signature** (replaced R6 `IOGPUMetalTexture` crash) |
| 4 | **P1** | **`com.apple.gpsd` crash/restart loop (`exit 255`)** | `launchctl print system/com.apple.gpsd`: `runs = 15`, `last exit code = 255`, pid `2824` | Open from R6 §2.6 (unowned) |
| 5 | **P2** | **`com.apple.ScreenTimeAgent` missing from `launchctl` -> `ScreenTimeWidgetExtension` XPC error loop (every 3 s)** | **6 `<Error>` + 8 `<Notice>` / 15 s**: `com.apple.ScreenTimeAgent.persistence` lookup failed (`error 3 - No such process`) | **NEW (unowned)** |
| 6 | **P2** | **`intelligenceflowd` `com.apple.if.planner` `NoSharedLock(6582)` + `MADService` embedding failures** | **17 `<Error>` / 15 s**; `com.apple.if.planner/` missing under `/private/var/MobileAsset/AssetsV2/locks/com.apple.UnifiedAssetFramework/` | **NEW (unowned)** |
| 7 | **P2** | **`com.apple.DragUI.druid` non-zero exit (`runs = 3`, `last exit code = 1`)** | `launchctl print system/com.apple.DragUI.druid`: `state = not running`, `runs = 3`, `last exit code = 1` | **NEW (unowned)** |
| 8 | **P2** | **`Sileo` `0xdead10cc` termination during `SQLite.Database` insert** | `Sileo-2026-12-19-211156.ips` (`RUNNINGBOARD code=3735883980`) | **NEW (unowned)** |
| 9 | **P2** | **`chronod` `QuartzCore: query_displays()+1772` `SIGABRT` at boot + 37 s** | `chronod-2026-12-19-194029.ips`, `launchctl`: `267 -6 com.apple.chronod` (`runs = 2`); `26` all-time `chronod` `.ips` | Open from R6 §2.7 (unowned) |
| 10 | **P2** | **`libxpc` `Failed to derive connection port; error 0xf`** | `10` `<Notice>` / 15 s (`chronod`, `ckdiscretionaryd`, `cloudd`) | Open from R5/R6 |
| 11 | **P2** | **`$JB/usr/bin/egrep` hardcoded `#!/bin/bash` bad interpreter** | Live error: `egrep: /bin/bash: bad interpreter: No such file or directory` (stock iOS has no `/bin/bash`) | **NEW (unowned)** |
| 12 | **P3** | **Daemon/policy hygiene items** | `backupd`+`atc` `nil personaIdentifier` + missing `MDM.plist`; `tccd` `UserEventAgent` `kTCCServiceMicrophone`; `runningboardd` `no bundleExecutable`; `us.diatr.shshd` exit `1`; `webinspectord` exit `1`; `wifid` `LQM-WiFi` (31x); missing `/private/var/hardware/dramecc/` | Secondary |

*(False-positive excluded: `cfprefsd` logged `228` `<Error>` lines (`Couldn't open <private> due to No such file or directory`), of which ~210 preceded CLI tools `ls`, `cat`, `grep`, `id`, `head` invoked by parallel audit sessions rather than system daemons.)*

---

## 3. High-Value Cross-Track Evidence Found for Peer Round 7 Tracks

- **`@photos-privacy-auth` (CRITICAL — root cause smoking gun for `coreauthd`):**
  - `coreauthd-2026-12-19-194109.ips` (pid `379`; live `launchctl`: `523 -6 com.apple.CoreAuthentication.daemon`, `runs = 3`, `last terminating signal = Abort trap: 6`).
  - `lastExceptionBacktrace`: `Foundation: -[NSXPCEncoder _checkObject:]+312` <- `_encodeUnkeyedObject:` <- `_sendReplyArgumentsOnly:` <- `coreauthd@0xd414` <- **`l8localauth.dylib: l8_daemon_credentialOfType+492 (@0xf4e4)`** <- `coreauthd@0xd320`.
  - Exact source defect: [l8_acmdaemon.m](file:///Users/tretrauit/Documents/code/Liter8/device/localauthfix/l8_acmdaemon.m#L84-L92) (`l8_acmdaemon_secure_data`) returns `LACSecureData`, and [l8_acmdaemon.m](file:///Users/tretrauit/Documents/code/Liter8/device/localauthfix/l8_acmdaemon.m#L112-L116) passes it directly to the XPC `reply(data, nil)` block. `NSXPCEncoder` throws an uncaught exception, aborting `coreauthd`.
  - Also note: `l8localauth.plist` injects only `SpringBoard`, `Preferences`, and `coreauthd` (not `Photos`), and `/private/var/mobile/.liter8*` does not exist (so the marker lives under `$JB/.liter8-localauth`, which could not be listed after SSH auth dropped; it is clearly armed because `l8_daemon_credentialOfType` ran).
  - **Fix note:** verify `24B156` `ContextPluginACM` `credentialOfType:originator:reply:` expected reply class (`NSData` vs `NSSecureCoding` wrapper) in the DSC before changing `l8_acmdaemon_secure_data()`.
- **`@files-app-open`:**
  - `Files-2026-12-19-221840.ips` (`pid 1986`, 5.0 s exit watchdog) and `Files-2026-12-19-221927.ips` (`pid 2519`, 10.0 s scene-update watchdog), both `0x8BADF00D` blocked in `mach_msg2_trap` <- `-[FPXPCAutomaticErrorProxy forwardInvocation:]+1596` <- `FileProviderOverride@0x1044` <- `FPCreateBookmarkableStringFromDocumentURLWithOptions+260` (injected: `roothideinit`, `libinjector`, `libroothide`, `l8files.dylib`).
  - Commit `20a5795` removed `com.apple.FileProvider`, `com.apple.CloudDocs`, `com.apple.DocumentManagerCore`, `com.apple.BrowserEngineKit`, and `com.apple.CloudKitDaemon` from [l8files.plist](file:///Users/tretrauit/Documents/code/Liter8/device/filesfix/l8files.plist), leaving only `com.apple.mobilesafari` and `com.apple.DocumentsApp`.
- **`@sileo-apps-fix`:**
  - **8 `.ips` reports** for `Patcher` (`wiki.qaq.umbra.patcher`, `21:21..22:09`): `DYLD` `Library missing: @loader_path/.jbroot/usr/lib/libroothide.dylib` (tried `.../Applications/Patcher.app/.jbroot/usr/lib/libroothide.dylib`).
  - Live `$JB/var/mobile/Library/RootHide/RootHideConfig.plist` contains only `appconfig: { com.lemon.lvoverseas: true }` (no `settings.whitelistMode` key; commit `20a5795` only seeds `whitelistMode=true` when the file does not already exist).
  - Live `$JB/usr/lib/TweakInject/` contains third-party `SpeedAds2k26.dylib` (`Dec 19 22:27`, `root:wheel`) and `iCleanerProCrack.dylib` (`Dec 19 21:19`, **`_installd:_installd`**).
- **`@powerd-cellular-daemons`:**
  - `Preferences-2026-12-19-194406.ips` and `Preferences-2026-12-19-195220.ips`: both `0x8BADF00D` 5.0 s exit watchdogs in `SettingsCellularUI: -[PSUICarrierSpaceManager capabilities]+260`.
  - `powerd[51]` still emits `_readPackAndBankBatteryData: bank[0] not found in IORegistry (bankCount=1)` despite `130` `kernel.hybrid-battery-pack.shim` records in `boot-kernel.json`; `AppleSmartBattery` exposes `"VirtualTemperature" = 3150`.
- **`@ane-espresso-arkit`:**
  - `ANECompilerService` / `aned` errors fell from `3,241 / 15 s` (R6) to **`0 / 15 s`**, and `Measure` had `0` crashes on this boot.
  - Residual errors: `mediaanalysisd[2242]` emitted `2` CoreML errors (`Failed to find precompiled E5 bundle`, `` `MLModelConfiguration`'s `.functionName` property must be `nil` unless the model type is ML Program. ``) and `2` MediaAnalysis errors (`Text encoding failed`); downstream `intelligenceflowd` saw `MADService.EmbeddingError Code=2/3` and `[MADService] Client XPC connection invalidated`.
- **`@apple-music-lossless`:**
  - `audiomxd(AudioToolbox)[142]` logged `2x` `MEMixerChannel.cpp GetParameters unimplemented for param 14` in the 15 s capture.
- **`@weather-metal-fix`, `@photos-thumbs-fix`, `@recents-snapshot-fix`:**
  - `/private/var/mobile/Library/Caches/com.apple.RenderBox/`, `default.pipelinelib/`, and `com.apple.IconsCache/` still do not exist on device; `0` `.ips` reports from `Weather`, `Photos`, `PosterBoard`, `MapKit.SnapshotService`, `Games`, `videocodecd`, or `iconservicesagent` on the `19:39:52+` boot.

---

## 4. Detailed Findings & Proposed Fix Designs (Unowned Bugs)

### 4.1 [P1] `com.apple.GSSCred` `SIGTRAP` Crash-Loop (`25x` on `19:39:52` Boot)

- **Evidence:** `25` `.ips` files (`GSSCred-2026-12-19-194033.ips` .. `222319.ips`), `launchctl`: `runs = 25`, `state = spawn scheduled`, `last terminating signal = Trace/BPT trap: 5`.
- **Stack:** `libsystem_trace.dylib: os_log_set_client_type+124 (imgOff=0x1a954)` <- `GSSCred@0xfacc` <- `dyld: start+6488`.
- **Injected images:** `['roothideinit.dylib', 'libinjector.dylib', 'libroothide.dylib']` (proving `lhook` injected `GSSCred` despite [lhook.deny](file:///Users/tretrauit/Documents/code/Liter8/device/launchdhook/lhook.deny#L10) listing `GSSCred`!).
- **Root cause:** In [lhook.c](file:///Users/tretrauit/Documents/code/Liter8/device/launchdhook/lhook.c#L154-L159), `GSSCred` is only in `kDefaultDeny`, **not** `kHardDeny` ([lhook.c](file:///Users/tretrauit/Documents/code/Liter8/device/launchdhook/lhook.c#L138-L144)). `denied_at()` ([lhook.c](file:///Users/tretrauit/Documents/code/Liter8/device/launchdhook/lhook.c#L553-L572)) replaces `kDefaultDeny` entirely whenever `$JB/etc/lhook.deny` exists (`base_denied = (from_file >= 0) ? from_file : name_in(kDefaultDeny, base)`). This is the exact failure mode that previously forced `usermanagerd` into `kHardDeny` (`lhook.c:133-141`). *(Unverified sub-detail: live `$JB/etc/lhook.deny` could not be read after SSH auth dropped, so we could not distinguish a stale on-device `lhook.deny` from a `denied_by_file_at()` mismatch.)*
- **Fix design:**
  1. Promote `"GSSCred"` from `kDefaultDeny` to `kHardDeny` in `device/launchdhook/lhook.c` (covers both spawn-time `lhook.c:1091` and constructor self-check `lhook.c:1738`, immune to stale/edited `etc/lhook.deny`).
  2. Keep `GSSCred` in `device/launchdhook/lhook.deny` and `device/launchdhook/install-sshrd.sh`, and update `device/sshrd_provision.sh` / `lhook` regression tests (`Tests/lhook-*-tests.py`) to assert `GSSCred` is hard-denied even when `etc/lhook.deny` exists and omits it.
  3. Rebuild/deploy `lhook.dylib` (on-device upgrade path: also ensure `$JB/etc/lhook.deny` contains `GSSCred`).

### 4.2 [P1] `Preferences` `EXC_BAD_ACCESS` / `Invalid Page` (`PC=0xc0ebf8000`, `FAR=0x2000000c0ebf8000`)

- **Evidence:** `Preferences-2026-12-19-195402.ips` (`pid 861`, `CODESIGNING code=2 Invalid Page`, `KERN_PROTECTION_FAILURE at 0xc0ebf8000`, `esr=0x82000004`, `lr=0x183ec46b0`).
- **Stack:** `0xc0ebf8000` (inside `Malloc Small rw-/rwx`) <- `Foundation: -[NSConcreteMapTable setObject:forKey:]+112` <- `UIKitCore: -[UIView _removeGeometryChangeObserver:]+148` <- `-[UIPredictionViewController _teardownHostedView]+224`.
- **Injected:** `roothideinit.dylib`, `libinjector.dylib`, `libroothide.dylib`, `l8cdp.dylib`, `l8localauth.dylib`, `l8rebootui.dylib`.
- **Significance:** Same high-byte-corrupted / invalid-target pointer class as R6 §2.5 (`Runner` `0x7000000002098333` / `0x680000000209fad4`, `Discord` `0x4800000001eeb6da`), now reproduced in pure Apple `Preferences` inside `NSConcreteMapTable` (suggesting a corrupted `NSPointerFunctions` callback pointer or heap/PAC mismatch, NOT Flutter/Discord code).
- **Smallest discriminating test:** Disassemble `24B156` `Foundation: -[NSConcreteMapTable setObject:forKey:]+112` to identify the exact indirect branch (`lr=0x183ec46b0`), and compare `Preferences` teardown with `l8*`/ElleKit disabled vs enabled.

### 4.3 [P1] `mediaanalysisd` `SIGABRT` Memory Reallocation Failure (`PHAssetResourceRequest`)

- **Evidence:** `mediaanalysisd-2026-12-19-214944.ips` (`pid 438`; live `launchctl`: `2242 -6 com.apple.mediaanalysisd`, `runs = 2`, `Malloc: 272.8M`).
- **Stack (`com.apple.photos.assetResources.fileIO`):** `Photos: -[PHAssetResourceRequest _finishWithFileURL:didBecomeAvailable:error:]+420` -> `_streamDataAtURL:error:dataHandler:+276` -> `Foundation: -[NSConcreteMutableData appendData:]+144` -> `_NSMutableDataGrowBytes+352` -> `CoreFoundation: __CFSafelyReallocateImpl+80` -> `__CFReallocationFailed+220` -> `_CFRaiseMemoryException+44`.
- **Root cause hypothesis:** Either a very large video/asset in the 8,858-item Photos library is being buffered wholesale into an `NSMutableData` exceeding `mediaanalysisd`'s jetsam/VM budget, or a corrupted/unexpected resource length triggers an oversized realloc.
- **Fix design:** First verify the specific resource URL/size (and whether `24B156` `Photos` `_streamDataAtURL:` streams chunked or full-file into `PHAssetResourceRequest`). Do not weaken jetsam limits blindly; fix the root cause (e.g. if a hybrid filesystem/MMAP/resource-size bug inflates reported size, fix that layer).

### 4.4 [P1] `com.apple.gpsd` Restart Loop (`exit 255`)

- **Evidence:** `launchctl print system/com.apple.gpsd` shows `runs = 15`, `last exit code = 255`, `pid = 2824` (`KeepAlive.SuccessfulExit = false`, `UserName = _gpsd`). Identical to R6 §2.6.
- **Next step:** Capture `idevicesyslog` filtered on `gpsd` across one restart of `com.apple.gpsd` (unverified in this session).

### 4.5 [P2] `ScreenTimeWidgetExtension` -> Missing `com.apple.ScreenTimeAgent.persistence`

- **Evidence:** `ScreenTimeWidgetExtension[2977]` logs **6 `<Error>`** + **8 `<Notice>`** in 15 s (repeating every `3.01 s`): `NSCocoaErrorDomain Code=4099 ... service named com.apple.ScreenTimeAgent.persistence was invalidated: Connection init failed at lookup with error 3 - No such process.`
- `launchctl list` (`726` jobs) contains **no** `ScreenTimeAgent` job.
- **Next step:** Verify on device whether `/System/Library/LaunchAgents/com.apple.ScreenTimeAgent.plist` (or `LaunchDaemons/`) exists, is disabled, or failed to bootstrap on the hybrid `24B156`/`22H390` build (unverified after SSH auth dropped).

### 4.6 [P2] `intelligenceflowd` `com.apple.if.planner` `NoSharedLock(6582)` + `MADService`

- **Evidence:** `17` `<Error>` lines in 15 s:
  - `2x MobileAsset` + `2x UnifiedAssetFramework`: `NoSharedLock(6582) ... /private/var/MobileAsset/AssetsV2/locks/com.apple.UnifiedAssetFramework/com.apple.if.planner/shared_locks/atomic_instance_latest.locker | errno:2` (`(SYMLINK)`).
  - Live listing of `/private/var/MobileAsset/AssetsV2/locks/com.apple.UnifiedAssetFramework/` confirms `16` sibling lock dirs exist (including `com.apple.linguisticdata`, fixed in R6) and **`com.apple.if.planner` is absent**.
  - Downstream errors: `ToolKitMonitor` `EmbeddingError Code=2/3`, `[MADService] Client XPC connection invalidated`, `[ToolboxUpdate] Task failed ... EmbeddingsDatabaseIndexingError Code=1` (matches `mediaanalysisd` E5/text-encoding errors).
- **Fix design:** Investigate why `mobileassetd` / `UAF` creates `com.apple.linguisticdata` but not `com.apple.if.planner` (compare `24B156` asset catalog/MobileAsset dir permissions vs `d331pap` A12 eligibility — iPhone XS Max is ineligible for Apple Intelligence, so verify whether provisioning/disabling `intelligenceflowd` vs seeding the lock directory is the clean root fix). Do not blindly create empty lock files without checking `mobileassetd` semantics.

### 4.7 [P2] `com.apple.DragUI.druid` Non-Zero Exit (`exit 1`)

- **Evidence:** `launchctl print system/com.apple.DragUI.druid`: `state = not running`, `runs = 3`, `last exit code = 1`, `program = /System/Library/PrivateFrameworks/DragUI.framework/Support/druid`, `UserName = mobile`, `EnablePressuredExit = true`.
- **Next step:** Trigger a drag-and-drop event while capturing `druid` syslog (unverified in this session) to determine whether `druid` exits `1` cleanly on idle or fails an entitlement/XPC/display check.

### 4.8 [P2] `Sileo` `0xdead10cc` Termination

- **Evidence:** `Sileo-2026-12-19-211156.ips` (`RUNNINGBOARD code=3735883980 = 0xdead10cc`).
- `T4 (SQLite.Database)` was inside `QueryType.insert(_:_:)` while `T0 (com.apple.main-thread)` waited synchronously in `SafeSet.contains(_:)` -> `_dispatch_sync_f_slow` -> `kevent_id`.
- **Note:** Upstream Sileo lock-across-suspend issue (`0xdead10cc`), unrelated to kernel patches; `9` older `Sileo-2026-12-18-*.ips` reports exist from earlier bootstrap work.

### 4.9 [P2] `chronod` `QuartzCore: query_displays()+1772` Boot Race

- **Evidence:** `chronod-2026-12-19-194029.ips`, exactly **37 s** after `19:39:52` boot (same `+37 s` signature as R6 `17:35:12 -> 17:35:49`); `launchctl`: `267 -6 com.apple.chronod`, `runs = 2`; `26` all-time `chronod` `.ips` files.
- **Next step:** Disassemble `24B156` `QuartzCore+0x102ea0` (`query_displays()+1772`) to check the exact abort predicate (missing display service Mach port during early `backboardd` bring-up vs IOMFB property mismatch).

### 4.10 [P2] `libxpc` `Failed to derive connection port; error 0xf`

- **Evidence:** `10` `<Notice>` lines in 15 s (`chronod` 2x, `ckdiscretionaryd` 4x, `cloudd` 4x), down from `48` (R5) and `14` (R6). Open since R5 (`mach_port_construct` flag drift between `22H390` and `24B156`).

### 4.11 [P2] `$JB/usr/bin/egrep` Hardcoded `#!/bin/bash` Bad Interpreter

- **Evidence:** Invoking `$JB/usr/bin/egrep` emits `egrep: /bin/bash: bad interpreter: No such file or directory`. `$JB/bin/bash` exists (symlink -> `.jbroot/usr/bin/bash`, with `$JB/bin/.jbroot -> ../.jbroot`), but stock iOS has no `/bin/bash`.
- **Fix design:** Check whether `grep`/`egrep`/`fgrep` wrapper scripts come from the RootHide bootstrap package (`device/install_bootstrap.sh`); rewrite shebang to `#!/bin/sh` (or `env`) in the bootstrap tooling/package and check sibling wrapper scripts under `$JB/usr/bin/`.

### 4.12 [P3] Secondary Hygiene Items

- **`backupd` + `atc`:** `backupd[2970]` logs `nil personaIdentifier for Invalid persona` (`MBErrorDomain Code=1`), propagated to `atc[2747]`, plus `MDM.plist` missing (`NSCocoaErrorDomain Code=260`, expected on non-MDM device). `l8persona.plist` scopes only to `installd`, `installcoordinationd`, and `appstored`.
- **`tccd` + `UserEventAgent`:** `Refusing executable path (/usr/libexec/UserEventAgent) which is not a bundle` for `kTCCServiceMicrophone` (`1x` in 15 s, unchanged from R6).
- **`runningboardd(CoreServices)`:** `Cannot generate canonicalExecutablePath for app <private> with no bundleExecutable set` (`1x` in 15 s).
- **`us.diatr.shshd`:** `runs = 1`, `last exit code = 1`; plist `Program` uses `$JB/bin/sh` while `ProgramArguments[1]` uses unprefixed `/usr/libexec/shshd-wrapper` (third-party package plist).
- **`com.apple.webinspectord`:** `runs = 3`, `last exit code = 1` (idle exit).
- **`wifid(WiFiPolicy)`:** `31` `LQM-WiFi` lines logged at `<Error>` level (normal telemetry noise).
- **`mmaintenanced`:** `/private/var/hardware/dramecc/` still absent.

---

## 5. Scoped Subsystem Audit Matrix (Current `19:39:52` Boot)

| Subsystem | Live Process / Launchctl State | 15 s Syslog (total / err / fault) | Notes / Unverified |
| --- | --- | ---: | --- |
| Safari / WebKit | `SafariBookmarksSyncAgent` pid `1057` (`-9`), `webinspectord` (`- 1`, `runs=3`) | 0 / 0 / 0 | Video/WebGL interactive playback **unverified** (SSH auth dropped / read-only) |
| Notifications / Push | `apsd` pid `171` (`0`) | 35 / 0 / 0 | Healthy in idle window |
| Messages / FaceTime | `imagent` `803` (`-9`), `identityservicesd` `65` (`0`), `facetimemessagestored` `2615` (`-9`) | 185 / 0 / 0 | BlastDoor unpack healthy; live messaging/calls **unverified** |
| Spotlight | `searchd` `203` (`0`), `hybridsearchd` `798` (`-9`) | 0 / 0 / 0 | `Spotlight/` dir active (`21:27`, `NSFileProtection*`, `MobileMailIndex`, `Priority`) |
| Widgets | `chronod` `267` (`-6`, `runs=2`), `WidgetRenderer-Default` `2744` (`0`) | 62 / 0 / 0 | `chronod` boot+37s `query_displays()` (§4.9); `ScreenTimeWidgetExtension` XPC loop (§4.5) |
| Mail / Calendar / Contacts | `maild` `417` (`0`), `calaccessd` `162` (`0`), `dataaccessd` `1876` (`-9`), `contactsd` `1748` (`-9`) | 47 / 0 / 0 | Healthy in idle window |
| Passwords / Keychain | `securityd` `130` (`0`), `AuthenticationServicesAgent` `419` (`0`), `keybagd` (`- -9`) | 0 / 0 / 0 | Healthy in idle window; interactive autofill/unlock **unverified** |
| AirDrop / Bluetooth | `bluetoothd` `103` (`0`), `sharingd` `77` (`0`), `rapportd` `101` (`0`) | 8 / 0 / 0 | Healthy in idle window; live AirDrop transfer **unverified** |
| Keyboard / Dictation | `kbd` `516` (`0`), `InputUI` `2727` (`-9`) | 0 / 0 / 0 | Healthy in idle window; interactive dictation **unverified** |
| Siri / Voice | `assistantd` `38` (`0`), `corespeechd` `194` (`0`), `siriactionsd` `158` (`0`), `systemvoiceassistant` `2761` (`-9`) | 0 / 0 / 0 | `intelligenceflowd` `219` (`0`): `17` err (§4.6); interactive Siri **unverified** |
| App Store / Updates | `appstored` `1655` (`-9`), `itunesstored` `1657` (`-9`), `installd` `2595` (`-9`), `storekitd` `1796` (`-9`) | 16 / 0 / 0 | Healthy in idle window; live download/update **unverified** |
| `PosterBoard` | `PosterBoard` `2730` (`-9`, `runs=6`) | 0 / 0 / 0 | `0` crashes this boot; interactive wallpaper editing **unverified** |
| `iconservicesagent` | `iconservicesagent` `1702` (`-9`, `runs=3`) | 0 / 0 / 0 | `0` `EXC_GUARD` this boot; `com.apple.IconsCache/` absent |
| `libxpc` | cross-process | `10` `<Notice>` `error 0xf` | Still open (§4.10) |
| `GSSCred` | `- -5 com.apple.GSSCred` (`runs=25`) | 0 / 0 / 0 | **P1 crash-loop (§4.1)** |
| `DragUI.druid` | `- 1 com.apple.DragUI.druid` (`runs=3`) | 0 / 0 / 0 | **P2 exit `1` (§4.7)** |

---

## 6. Unverified Items & Next Actions

1. **Read-only live checks blocked by mid-session Dropbear auth rejection:**
   - Live `$JB/etc/lhook.deny` contents (confirm whether `GSSCred` is absent from the live file; fix promotes `GSSCred` to `kHardDeny` regardless).
   - Live `com.apple.ScreenTimeAgent` plist presence/state.
   - Live `$JB/.liter8-localauth` marker confirmation (for `@photos-privacy-auth`).
   - Targeted syslog captures across `com.apple.gpsd` restart (§4.4) and `DragUI.druid` trigger (§4.7).
2. **DSC checks (offline, `24B156` OS DMG `141-09290-223.dmg`, not mounted in Phase 1):**
   - `Foundation: -[NSConcreteMapTable setObject:forKey:]+112` (`lr=0x183ec46b0`, §4.2 `Preferences`).
   - `Photos: -[PHAssetResourceRequest _streamDataAtURL:error:dataHandler:]` (§4.3 `mediaanalysisd`).
   - `QuartzCore+0x102ea0` (`query_displays()+1772`, §4.9 `chronod`).
   - `ContextPluginACM` `credentialOfType:originator:reply:` reply class (`@photos-privacy-auth`).
3. **Interactive device checks (not exercised in read-only Phase 1):** Safari video/WebGL, Messages/FaceTime, AirDrop, Keyboard/Dictation, Siri/Voice, App Store download/update, PosterBoard editing, and Passwords/Keychain autofill.

*(Sensitivity check: all UDIDs, ECIDs, serial numbers, CrashReporter keys, pairing records, and credentials were excluded from this report.)*
