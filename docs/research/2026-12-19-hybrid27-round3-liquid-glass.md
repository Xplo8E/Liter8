# Hybrid iOS 27.2.1 (`24B156`) on `22H390` (`iPhone11,6` / `d331pap`) — Round 3 Track 3: Liquid Glass Settings Investigation

Date: 2026-12-19  
Target: `iPhone11,6` (`d331pap`, A12) booting `24B156` (iOS 27.2.1) userland on `22H390` (iOS 18.7.12) kernel (`590`-record `boot-hybrid-sep` plan in `work-d331pap-hybrid27/patch-records/boot-kernel.json`, including `kernel.hybrid-iogpu: 50`, `kernel.hybrid-iomfb: 21`, `kernel.hybrid-hid-event: 175`)  
Track: `liquid-glass-ui-2` (Track 3)  
Symptom under investigation: Changing the Liquid Glass level in Settings causes the Settings app (`Preferences`) to quit immediately.  
Status: **Root cause NOT yet captured / NO code patch emitted.** Static disassembly rules out intentional stock iOS 27 exit/relaunch on `UIViewGlassTintAmount` changes, and live CrashReporter logs contain **zero** crash/exit records corresponding to the `11:27:28` Liquid Glass preference write. All four `2026-12-19` `Preferences-*.ips` logs on device are `0x8badf00d` watchdogs in `Settings -> General -> About` (`CommCenter[106]` deadlock, Track 2 scope). A real P2 donor-mismatch finding in `QuartzCore.framework/default.metallib` (missing A12 `g11p` precompiled slice) is documented below, though `MTLCompilerService` compiled every fallback pipeline with `0` failures in the `boot590` capture.

---

## Executive Summary

1. **No Liquid Glass crash or termination log exists on the live device.**
   - Every `Preferences-*.ips` report from the current `11:22` boot (`112354`, `112436`, `112705`, `112839`) is a `bug_type: 509` `0x8badf00d` (`2343432205`, namespace `<0xA>`) watchdog whose main thread is blocked identically in `-[PSListController viewDidLoad]` -> `-[PSListController specifiers]` -> `d4601cbc` (`+0x7b6c -> +0xa480 -> +0xc3f4`) -> `_CTServerConnectionCopyFirmwareVersion` -> `xpc_connection_send_message_with_reply_sync` -> `mach_msg2_trap` waiting on `CommCenter[106]` (Track 2 / board #11).
   - `/var/mobile/Library/Preferences/com.apple.UIKit.plist` was successfully written at **`2026-12-19 11:27:28`** with `UIViewGlassEverEditedInSettings = true` and `UIViewGlassTintAmount = <real>0.0</real>`.
   - Zero `.ips` reports exist in `/var/mobile/Library/Logs/CrashReporter/`, `Retired/`, or `/Library/Logs/CrashReporter/` near `11:27:28` (and zero `JetsamEvent-*.ips`, `MTLCompilerService-*.ips`, `backboardd-*.ips`, or `SpringBoard-*.ips` reports exist during the `11:22` boot; newest `MTLCompilerService-*.ips` is `10:15:21`, newest `backboardd-*.ips` is `10:15:50`, newest `SpringBoard-*.ips` is `10:36:44`).
2. **Stock iOS 27 (`24B156`) does NOT intentionally exit or relaunch `Preferences` when changing Liquid Glass tint.**
   - Full stub/selector audit of `AppearanceSettings.bundle/AppearanceSettings`, `DisplayAndBrightnessSettings` (`DBSLiquidGlassView` / `DBSLiquidGlassModel`), and `UIKitCore` (`_UIViewGlassSetTintAmount`, `__UIViewGlassClearCachedTintAmountObserver`, `_UIViewGlassGetTintAmount`, `func_18485941c`, `_Glass.systemTintAmount`) shows **zero** calls to `exit`, `abort`, `kill`, `RBSTerminate*`, `SBSRelaunchAction`, `FBSSystemService`, or `BKS*`.
   - Unlike Display Zoom (`DBSDisplayZoomConfigurationController`, which explicitly imports `SBSRelaunchAction` / `FBSSystemService`), changing Liquid Glass tint only persists `UIViewGlassTintAmount` (and `UIViewGlassEverEditedInSettings = true` for `com.apple.Preferences`), posts Darwin notification `UIViewGlassTintAmountUpdateNotification`, clears the cached `NSNumber`, and updates UIKit's `@Observable` `_Glass.systemTintAmount` backing store via `UIViewGlassTintAmountDidChangeNotification`.
3. **Observed secondary hybrid mismatch (P2, not proven to quit `Preferences`):**
   - `QuartzCore.framework/default.metallib` (`8,682,464` B, from the `iPhone12,3/12,5` A13 donor) contains `slice[0]` (`CPU_TYPE_AIR` `air64_v29-apple-ios27`) and `slice[1]` (`CPU_TYPE_APPLEGPU`, `cpusubtype=0xd2` = A13 `g12p`). On A12 (`g11p`), `slice[1]` misses every pipeline lookup (`46` `<Fault>` lines across `26` unique shaders, including `6` glass shaders in `/tmp/boot590_syslog.txt`), forcing `MTLCompilerService[195]` to JIT-compile from `slice[0]` via `air version 2.7` upgrade pass (`39` `SUCCESS`, `0` `FAIL`, `1.82–186.39 ms`, `1,304.54 ms` total).
4. **No speculative patch created.** Per `AGENTS.md`, no kernel resolver or userland shim is authored without a captured crash/termination reason proving a concrete ABI or runtime defect. The smallest discriminating live test is specified in Section 5.

---

## 1. Live Device Evidence (`iPhone11,6`, `11:22` Boot)

### 1.1 Exact Timeline Around `11:27:28`

| Timestamp (`+0700`) | Event / Artifact | Evidence |
| --- | --- | --- |
| `11:22:38` | `ResetCounter-2026-12-19-112238.ips` | Start of current boot (`SpringBoard[357]`, `backboardd[72]`, `CommCenter[106]` still running from `11:22AM` in `ps aux` at `11:42AM`). |
| `11:23:54` | `Preferences-2026-12-19-112354.ips` | PID `506`, `uptime=160s`, `bug_type: 509`, `0x8badf00d`: `Failed to terminate gracefully after 5.0s` (`WatchdogEvent: process-exit`, `WatchdogVisibility: Background`, app CPU `0.016s`). |
| `11:24:36` | `Preferences-2026-12-19-112436.ips` | PID `547`, `uptime=200s`, `bug_type: 509`, `0x8badf00d`: `Failed to terminate gracefully after 5.0s` (`WatchdogEvent: process-exit`, `WatchdogVisibility: Foreground`, app CPU `0.216s`). |
| `11:27:05` | `Preferences-2026-12-19-112705.ips` | PID `659`, `uptime=350s`, `bug_type: 509`, `0x8badf00d`: `Failed to terminate gracefully after 5.0s` (`WatchdogEvent: process-exit`, `WatchdogVisibility: Foreground`, app CPU `0.019s`). |
| `11:27:08` | `com.apple.springboard.plist` mtime | Unrelated SpringBoard plist update (no `glass`/`liquid`/`tint`/`solarium` keys present). |
| `11:27:16` | `com.apple.accessibility.heard.plist` mtime | Coincides with `heard[671]` launch. (`com.apple.Accessibility.plist` stayed at `10:32:54`.) |
| **`11:27:28`** | **`com.apple.UIKit.plist` mtime** | **Contains `Dictation Enabled = false`, `UIViewGlassEverEditedInSettings = true`, `UIViewGlassTintAmount = <real>0.0</real>` (exact XML verified via `plutil -convert xml1`).** |
| `11:28:39` | `Preferences-2026-12-19-112839.ips` | PID `678`, `uptime=440s`, `bug_type: 509`, `0x8badf00d`: `scene-update watchdog transgression ... 10.00 seconds` (`WatchdogVisibility: Background`, app CPU `0.307s`, `pageIns=115`, `userTimeTask=2.948s`). Neighbor PIDs include `665` (unnamed, `Process 665 is in transition type 1`), `667 AppStoreSettingsAppIntents`, `671 heard`, `675 MTLCompilerService`, `677 ReportCrashService`. |
| `11:28AM+` | `Preferences[719]` | Running in `ps aux` at `11:42AM`; no newer `.ips` written in `/var/mobile/Library/Logs/CrashReporter/` (re-checked during investigation). |

### 1.2 Symbolized Main Thread of All Four `Preferences-*.ips` Logs

Using `ipsw dyld a2s` against `work-d331pap-hybrid27/hybrid-bundle/preboot-stage/Cryptexes/OS/System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64e` (UUID `07ef4a9a-c939-3bec-a8a7-0b100fe5813f`), all four `Preferences` stackshots share the exact same top main-thread frames:

```text
libsystem_kernel.dylib  _mach_msg2_trap + 8
libdispatch.dylib       __dispatch_mach_send_and_wait_for_reply + 496
libxpc.dylib            _xpc_connection_send_message_with_reply_sync + 300
CoreTelephony           _SendXpcMessageWithReplyAndRetry(...) + 144
CoreTelephony           SendXpcMessageIf(...) + 284
CoreTelephony           _CTServerConnectionCopyFirmwareVersion + 244
d4601cbc                +0xc3f4 -> +0xa480
Preferences.framework   -[PSListController specifiers] + 132
Preferences.framework   -[PSListController viewDidLoad] + 256
UIKitCore               -[UIViewController _sendViewDidLoadWithAppearanceProxyObjectTaggingEnabled] + 92
UIKitCore               -[UIViewController loadViewIfRequired] + 964
UIKitCore               -[UIViewController view] + 24
SwiftUI                 UIKitPlatformViewHost / AttributeGraph / UpdateCycle / GSEventRunModal / _UIApplicationMain
Preferences (60340f57)  +0x33c0
```

- `AppearanceSettings` (`UUID A17B0A85-62AE-391D-BC09-366A257D753B`, SHA-256 `edae721a0226acffee3888a7a04dde89dcc603d491f41aeb758fb573a8721c3e`) and `DisplayAndBrightness` (`UUID 177E1D66-5B8C-3252-AE30-9440146B94F6`, SHA-256 `8b3256ea82ef9350518c06ef67fbafbb537873824fc25c9048dc29a483440965`) do **not** match `d4601cbc-90a5-3987-9141-c0c4e404c537` and do **not** link `CoreTelephony`.
- Track 4 (board #11) confirmed `CommCenter[106]` holds `tid 2146: spinlock 0xcb0f2a974 (turnstile has unknown inheritor)` across the `112537`, `112623`, and `112839` stackshots.
- Note: `Process 665 is in transition type 1` in `112839.ips` has an empty `procname` in the stackshot, so we cannot determine whether PID `665` was an earlier exiting `Preferences` instance or another transient process between `11:27:05` and `11:28:39`.

### 1.3 Prior-Boot Graphics/Shader Crashes (Not Current `11:22` Boot)

- `MTLCompilerService-2026-12-19-101521.0002.ips` (from `10:15`, prior boot): `EXC_BAD_ACCESS` / `SIGSEGV` at `0x0` in `libLLVM.dylib llvm::UndefValue::get(llvm::Type*) <- AGXCompilerCoreG9G12 AGCLLVMStatelessFragmentShader::buildWriteFramebuffer(...)`.
- `backboardd-2026-12-19-101550.0002.ips` (prior boot) and `SpringBoard-2026-12-19-103103.ips` (prior boot, `MobileSafety.dylib` / `STTelephonyStateProvider`) / `SpringBoard-2026-12-19-103644.ips` (`CoreMotion` `SIGABRT`) all predate `11:22`.
- None of these recurred in `/var/mobile/Library/Logs/CrashReporter/` during the `11:22` boot.

### 1.4 Active Hybrid Kernel & GPU State

- `work-d331pap-hybrid27/patch-records/boot-kernel.json` contains `590` records, including `kernel.hybrid-iogpu: 50`, `kernel.hybrid-iomfb: 21`, `kernel.hybrid-hid-event: 175`, `kernel.hybrid-sysctl: 46`, `kernel.hybrid-sandbox: 3`, `kernel.hybrid-shared-region: 2`, `kernel.hybrid-mach-port-guard: 2`, `kernel.hybrid-corecapture: 2`, `kernel.hybrid-posix-spawn: 1`.
- `/System/Library/Extensions/AGXMetalA12.bundle/AGXMetalA12` on device is the reconstructed `4,985,568`-byte A12 binary (alongside `.liter8-hybrid27-orig` backups and `22H390` `ds.g11p`, `ei_rt.metallib`, `metal_rt.metallib`, etc.).
- `dsc-a12-va-mask-records.json` (`335` records) only patches `dsc.codesignature`, `dsc.libobjc`, and `dsc.libswiftCore`.

---

## 2. Static & Disassembly Analysis of Liquid Glass (`24B156`)

### 2.1 End-to-End Setting Mutation Path

1. **`/System/Library/PreferenceBundles/AppearanceSettings.bundle/AppearanceSettings`** (`160,704` B)
   - Imports `DBSLiquidGlassView` and `DBSLiquidGlassModel` from `/System/Library/PrivateFrameworks/Settings/DisplayAndBrightnessSettings.framework/DisplayAndBrightnessSettings`.
   - Formats `tintAmount` (`< 0.5` -> `LIQUID_GLASS_TINT_DESCRIPTION_CLEAR`, `== 0.5` -> `DEFAULT`, `> 0.5` -> `TINTED`).
   - Non-stdlib/non-SwiftUI imports are strictly `_CTFontCreateWithNameAndOptions`, `_PSDisplayZoomCapability`, `_UISUserInterfaceStyleModeValueIsAutomatic`, `__AXSEnhanceTextLegibilityEnabled`, `__AXSReduceMotionEnabled`, `__AXSSetEnhanceTextLegibilityEnabled`, `__AXSSetReduceMotionEnabled`, `_os_log_type_enabled`. Zero process-exit or RBS/SBS symbols.

2. **`DisplayAndBrightnessSettings` (`dyld_shared_cache_arm64e.67`)**
   - `DBSLiquidGlassModel.setTintAmount(_:)` (`0x2aa6624e8`): clamps `s0` to `[0.0, 1.0]`, writes `[x20 + 0x10]` under `ObservationRegistrar.withMutation`, wraps the float in `NSNumber`, and calls stub `0x2b00b6720` -> `_UIViewGlassSetTintAmount` (`0x1855c5000`), then returns (`retab`).
   - `DBSLiquidGlassModel.setPreviewTintAmount(_:)` (`0x2aa66241c`): updates `[x20 + 0x10]` in memory only, no defaults write.
   - `DBSLiquidGlassModel.turnOffAccessibilityTransparency...` (`0x2aa6625d4`): calls `__AXSSetDarkenSystemColors(0)` (`0x18fd1c47c`) and `__AXSSetEnhanceBackgroundContrastEnabled(0)` (`0x18fd1a1dc`).
   - Complete call audit of `0x2aa646000..0x2aa64a000` and `0x2aa661000..0x2aa663c00` (`128` resolved direct stubs + `16` ObjC selector stubs):
     - Direct stubs resolve strictly to `libobjc.A.dylib` (12), `libobjcMsgSend.dylib` (1), `Foundation` (6), `libswift_Concurrency` (4), `libswiftCore` (57), `CoreGraphics` (2), `SwiftUICore` (20), `SwiftUI` (11), `Accessibility` / `Observation` (7), `libAccessibility` (3: `__AXSSetEnhanceBackgroundContrastEnabled`, `__AXSSetButtonShapesEnabled`, `__AXSSetDarkenSystemColors`), and `UIKitCore` (5: `_UIViewGlassGetTintAmount`, `_UIViewGlassSetTintAmount`, `_UIViewGlassGetLegibilitySetting`, `_UIAccessibilityIsReduceTransparencyEnabled`, `_UIAccessibilityDarkerSystemColorsEnabled`).
     - ObjC selectors are strictly: `mainBundle`, `currentDevice`, `defaultCenter`, `removeObserver:`, `floatValue`, `addObserverForName:object:queue:usingBlock:`, `bounds`, `sharedApplication`, `mainQueue`, `userInterfaceIdiom`, `navigationController`, `popViewControllerAnimated:` (called from `0x2aa6613bc` inside `UIViewController.dbs_popViewController()`, which precedes `DBSLiquidGlassModel` at `0x2aa66145c`), `traitCollection`, `screen`, `initWithFloat:`, `connectedScenes`.
     - **Zero** calls to `exit`, `abort`, `kill`, `RBSTerminate*`, `FBSSystemService`, or `SBSRelaunchAction` (note: `DisplayAndBrightnessSettings` imports `SBSRelaunchAction` and `FBSSystemService` for `DBSDisplayZoomConfigurationController setDisplayZoomMode:withRelaunchURL:`, not for Liquid Glass).

3. **`UIKitCore` (`dyld_shared_cache_arm64e.01`)**
   - `_UIViewGlassSetTintAmount` (`0x1855c5000`):
     - Rounds input to `1/20` (`fmul d0, d0, #20; frinta; fdiv #20`), converts to float `NSNumber`, writes `UIViewGlassTintAmount` (`0x1e2336b60`) to `__UIKitUserDefaults()`.
     - Checks `__UIMainBundleIdentifier()`:
       - If `"com.apple.Preferences"` (`0x1e22ea2c0`): sets `UIViewGlassEverEditedInSettings` (`0x1e2336bc0`) = `true`.
       - Else if `"com.apple.purplebuddy"` (`0x1e22ea2e0`): sets `UIViewGlassEverEditedInBuddy` (`0x1e2336ba0`) = `true` and rounds `UIViewGlassBuddyTintAmount` (`0x1e2336b80`) to `1/10`.
     - Calls `[defaults synchronize]`. If true, calls `CFNotificationCenterPostNotification(darwin, "UIViewGlassTintAmountUpdateNotification", NULL, NULL, true)` and clears `__MergedGlobals` (`0x1ede1a7a8`).
   - `_UIViewGlassGetTintAmount` (`0x1848f9da0`) & `___UIViewGlassGetTintAmount_block_invoke` (`0x1848f9e98`):
     - Registers `__UIViewGlassClearCachedTintAmountObserver` (`0x1855c4f8c`) on Darwin notify center for `UIViewGlassTintAmountUpdateNotification`.
   - `__UIViewGlassClearCachedTintAmountObserver` (`0x1855c4f8c`):
     - Clears cached `NSNumber` and posts `UIViewGlassTintAmountDidChangeNotification` (`0x1e2336be0`) on `[NSNotificationCenter defaultCenter]`.
   - Observers of `_UIViewGlassTintAmountDidChangeNotification` (`0x1e0615370`) in `UIKitCore`:
     - `func_18485941c` -> block `0x185fc1fe8` -> `0x185fc1940` -> `0x185fc1ab8` -> `_UIViewGlassGetTintAmount()` -> `0x1848f9ee4` (`ObservationRegistrar.withMutation` backing `_Glass.systemTintAmount` at `0x185ff4f94`, called by `UIHostingViewBase._updateEnvironment(_:)` at `0x18486374c`).
     - `func_184883174` (notification-name list including locale, timezone, power state, legibility, and tint change).

4. **Cross-DSC Notification & Key Scan**
   - Scanning `dyld_shared_cache_arm64e.[0-9][0-9]*` (excluding `.a2s`, `.symbols`, `.atlas`, `.a12`, `.dyldlinkedit`) for `UIViewGlassTintAmountUpdateNotification`, `UIViewGlassTintAmountDidChangeNotification`, `UIViewGlassLegibilityUpdateNotification`, `UIViewGlassLegibilityDidChangeNotification`, and `UIViewGlassTintAmount` found references strictly in:
     - `.01` (`UIKitCore`: getter/setter/observer above),
     - `.19` (`SetupAssistant`),
     - `.36` (`SpringBoard`: `SBLiquidGlassLegibilityMetric handleEvent:withContext:` at `0x227a9f294`, read-only telemetry reading `UIViewGlassTintAmount`, `UIViewGlassBuddyTintAmount`, `UIViewGlassEverEditedInBuddy`, `UIViewGlassEverEditedInSettings`).
   - Scanning `/Applications/Preferences.app/Preferences` (`2,106,256` B, UUID `60340F57-B56B-3074-ABDE-20E4671CEACE`, SHA-256 `ed15cef9f6f3c0de555572b7dc33f8e2115b7e0345eaeec5a6353e3f1a1f38a1`) found `RBSTerminateRequest` / `RBSTerminateContext` only under `"Settings Debug Menu"` (`0x10008fe58`) and `SBSPresentPowerDownUI` / `SBReboot` under `0x10008eb58` / `0x10008ec70`, with zero `glass`/`liquid`/`UIViewGlass` strings.

---

## 3. Secondary Finding: `QuartzCore/default.metallib` Missing A12 (`g11p`) Binary Archive (P2)

- `/System/Library/Frameworks/QuartzCore.framework/default.metallib` (`8,682,464` B, copied from the `24B156` `iPhone12,3/12,5` A13 donor) is a 2-slice fat container (`0xcafebabe`):
  - `slice[0]`: `cputype=0x1000017` (`CPU_TYPE_AIR`), `cpusubtype=0xd`, `off=0x30`, `sz=0x295fc4`, `MTLB` `(1, 2, 9, 0x8200, 27, 2)`, target triple `air64_v29-apple-ios27`. Contains `glass_background_sdf_all_lph`.
  - `slice[1]`: `cputype=0x1000013` (`CPU_TYPE_APPLEGPU`), `cpusubtype=0xd2` (`210`, **A13 `g12p`**), `off=0x296000`, `sz=0x5b1be0`, `MH_MAGIC_64` `GPU_EXECUTE`. Contains `glass_background_sdf_all_lph` compiled for `g12p`, not `g11p`.
- `/System/Library/Frameworks/QuartzCore.framework/default.pipelinelib/` is empty.
- In `/tmp/boot590_syslog.txt` (`11:22:44.416`–`11:22:52.293`, before `11:27:28`):
  - `backboardd(QuartzCore)[72]` logged **`46`** `<Fault>: Metal failed to load render pipeline` binary-archive misses across **`26`** unique shaders, including `6` glass shaders (`glass_background_all_lph`, `glass_background_cr_lph`, `glass_background_r_lph`, `glass_background_sdf_all_lph`, `glass_background_sdf_cr_lph`, `glass_foreground_sdf_lph`), with `air-nt = 0000...0000`.
  - `MTLCompilerService(MTLCompiler)[195]` logged **`39`** `Compilation SUCCESS` entries for `ParentProcessName=backboardd_72` (`MTLCompiler upgrade pass forced to use air version 2.7`, `1.82–186.39 ms`, `1,304.54 ms` total) and **`0`** failures.
- **Impact:** Adds ~`1.3s` boot-time shader JIT compilation and `<Fault>` noise (P2). It is **not** proven to cause `Preferences` to quit, though a runtime `AGXCompilerCoreG9G12` crash during live Liquid Glass shader compilation remains possible (cf. historical `10:15:21` `llvm::UndefValue::get` crash on a prior boot).

---

## 4. Files Created / Modified & Shared Wiring

- **Created:** `docs/research/2026-12-19-hybrid27-round3-liquid-glass.md` (this report).
- **Modified:** None. No Swift resolver, device hook, script, or shared wiring file was edited.
- **Shared-file wiring needed:** None at this time.

---

## 5. Verification Status & Smallest Discriminating Next Test

### Verified (Host & Live Read-Only Inspection)
- Live `Preferences-2026-12-19-{112354,112436,112705,112839}.ips` downloaded, parsed, and main threads symbolized against `24B156` DSC (`ipsw dyld a2s`).
- Live `/var/mobile/Library/Preferences/{com.apple.UIKit,com.apple.Accessibility,com.apple.springboard}.plist` inspected and exact mtimes verified via `/bin/ls -laT`.
- Live `/Applications/Preferences.app/Preferences`, `/System/Library/PreferenceBundles/AppearanceSettings.bundle/AppearanceSettings`, `/System/Library/PreferenceBundles/DisplayAndBrightness.bundle/DisplayAndBrightness`, and `/System/Library/Frameworks/QuartzCore.framework/default.metallib` downloaded and analyzed locally.
- `/tmp/boot590_syslog.txt` (`127,228` lines, `11:22:44.416`–`11:22:52.293`) checked for `MTLCompilerService`, `QuartzCore`, `glass_background`, and `Preferences` entries.
- No Swift/Python/C code changed; `swift build` / `swift test` / `make integration` were not run (`N/A`).

### Unverified (Requires Live UI Repro + Syslog)
We cannot rule out:
1. A non-logged clean `exit(0)` or `SIGKILL` triggered in a process/listener outside `DBSLiquidGlassView`/`DBSLiquidGlassModel`'s direct call graph when `UIViewGlassTintAmount` changes live (`0.0` <-> `0.5` <-> `1.0`).
2. A live `UIKitCore` / `SwiftUI` / `CoreMaterial` / `QuartzCore` / `MTLCompilerService` / `IOGPU` failure when redrawing `DBSLiquidGlassPreviewView` or Settings chrome at a new tint value (e.g., reproducing the prior-boot `10:15:21` `AGCLLVMStatelessFragmentShader::buildWriteFramebuffer` `SIGSEGV`, or an unreported `SpringBoard`/`runningboardd` kill).
3. Whether `Preferences` PID `665` (empty name, `transition type 1` in `112839.ips`) exited during the `11:27:28` change.
4. Whether the reported symptom disappears after fixing the Track 2 `CommCenter[106]` deadlock (unlikely to explain an immediate exit at `11:27:28`, but eliminates the `0x8badf00d` background noise).

### Smallest Discriminating Test
1. Keep the live device running (ideally after Track 2's `CommCenter[106]` fix) and start `idevicesyslog` on the host redirected to a file.
2. Open `Settings -> Display & Brightness -> Liquid Glass` and change the Liquid Glass slider (`Clear` `0.0` -> `Default` `0.5` -> `Tinted` `1.0`).
3. Immediately record:
   - The `runningboardd` / `SpringBoard` / `Preferences` / `backboardd` / `MTLCompilerService` / `cfprefsd` log lines around the exit (exact exit status/signal/termination reason: `exit(0)`, `RBSTerminateRequest`, `SIGSEGV`, `SIGABRT`, `0x8badf00d`, or `MTLCompiler` fault).
   - Any newly created `/var/mobile/Library/Logs/CrashReporter/{Preferences,MTLCompilerService,backboardd,SpringBoard}-*.ips` file.
   - `Preferences` PID before and after the tap, plus `com.apple.UIKit.plist` value/mtime.
