# Hybrid27 Round 6 — Proactive Live System Audit

- **Date:** 2026-12-19
- **Agent:** `proactive-system-audit`
- **Target:** `iPhone11,6` (`d331pap`), `24B156` (iOS 27.2.1) userland on `22H390` (iOS 18.7.12, `xnu-11417.140.69.706.66~1`) kernel/SEP
- **Active baseline:** 1,339-record `boot-hybrid-sep` (`kern.boottime`: `Sat Dec 19 17:35:12 2026`, uptime ~42 min at capture)
- **Scope:** Read-only live SSH (port `2252`), 15 s unfiltered `idevicesyslog` capture (`110,809` lines / `102,482` parsed: `4,081` `<Error>`, `5` `<Fault>`, `7,702` `<Notice>`, `12,814` `<Info>`, `77,880` `<Debug>`), exhaustive scan of **all `539` `.ips` reports** in `/var/mobile/Library/Logs/CrashReporter/` (`1` retired, `0` in `/Library/Logs/CrashReporter/`), `launchctl list` / `launchctl print`, `ioreg`, and static inspection of `donor-overlay/AGXMetalA12` and `kc24.bin`. No source files were modified.

---

## 1. Executive Summary & Ranked Undiscovered Bugs

Prior Round 5 fixes **cleared** the worst Round 5 storms (`searchd`, `assetsd`, `maild`, `coreduetd` CPU, `bluetoothd`, `backboardd` `IOSurfaceQueryTransactionList`, `mDNSResponder -65537`, `mapssyncd 134100`, `com.apple.linguisticdata`, and `nw_channel_create_with_attributes` SIGTRAPs — see §3).

Proactive auditing on the `17:35:12` boot surfaced **new, concrete, high-impact bugs** (excluding issues already assigned to peer Round 6 tracks, which are cross-referenced where they share a root cause):

| Rank | Severity | Bug / Subsystem | Current-Boot Evidence | Owner / Cross-Track |
| ---: | --- | --- | --- | --- |
| 1 | **P0** | **`AGXMetalA12` (`22H390`) -> `IOGPU` (`24B156`) `initWithDevice:descriptor:iosurface:plane:field:args:argsSize:` `argsSize=0x68` ABI abort** | **5 processes, 7 crashes** on `17:35` boot (`Games` 2x, `Preferences`/`AVTStickerGenerator` 2x, `Photos` 1x, `mediaanalysisd` 1x, `videocodecd` 1x); `mediaanalysisd` & `videocodecd` at `launchctl` exit `-6` | **Unifies** `games-app-crash` & `thumbnails-iosurface-img` + newly discovered `mediaanalysisd`, `videocodecd`, `Preferences` |
| 2 | **P0** | **ANE / Espresso compilation failure (`status=-2`, `ANE device not open`)** | **3,241 `<Error>` lines / 15 s** (`mediaanalysisd` `2,015`, `ANECompilerService` `692`, `aned` `534`); `cp=65568` (ANE) fails while `cp=65552` (CPU/MPS) succeeds; blocks SCML/Vision/SceneNet/Blur | **New (undiscovered)** |
| 3 | **P1** | **`PosterBoard` crash-loop in `MPSImage` / `CIAreaAverageProcessor` -> `MTLReportFailure`** | **7 crashes** (`18:02:15..18:02:56`) in `PosterBoard` | **New (undiscovered)** — likely shared `AGXMetalA12` vs `24B156` Metal/MPS ABI |
| 4 | **P1** | **`Measure` crash-loop in `ARKitCore: -[ARSISemanticSegmentationTechnique _prepareOnce:]`** | **3 crashes** (`18:05:20..18:05:22`) | **New (undiscovered)** — likely downstream of #2 (ANE/Espresso) |
| 5 | **P1** | **`Runner` (`notes.3u`) ObjC/pointer-tag corruption & nib-decoder crashes** | **4 crashes** (`17:43:04`, `17:58:58.000`, `17:58:58`, `17:59:00`); two `EXC_BAD_ACCESS` on `0x7000000002098333` / `0x680000000209fad4` (same class as prior-boot `AegirPoster` & `Discord-150427`) | **New reproducer** of open corruption class |
| 6 | **P1** | **`com.apple.gpsd` crash/restart loop (`last exit code = 255`)** | `runs = 15`, `last exit code = 255` in `launchctl print system/com.apple.gpsd` | **New (undiscovered)** — check with `maps-weather-findmy` |
| 7 | **P2** | **`chronod` (`QuartzCore: query_displays()`) boot-time `SIGABRT`** | **1 crash** on `17:35` boot (`17:35:49`, `launchctl` exit `-6`, `runs = 2`); **19x** all-time (`replicatord` 16x, `contextstored` 14x, `healthappd` 3x, `callservicesd` 1x) | **New root cause** (early boot / `backboardd` race) |
| 8 | **P2** | **`iconservicesagent` `EXC_GUARD` `os_fault` (fully transparent flattened image)** | **5 reports** (`17:36:57..17:43:26`) | **New (undiscovered)** — cross-check `thumbnails-iosurface-img` |
| 9 | **P2** | **`AppleSmartBatteryPack` / `bank[0]` & `VirtualTemperature` mismatch** | `dasd` `50x/15s` `VirtualTemperature unavailable across all AppleSmartBatteryPack nodes`; `powerd` `_readPackAndBankBatteryData: bank[0] not found in IORegistry (bankCount=1)` | Gap in `KernelHybridBatteryPackResolver` |
| 10 | **P2** | **`Preferences` `0x8BADF00D` 10 s watchdog in `SettingsCellularUI`** | `Preferences-2026-12-19-173754.ips` (3x all-time) in `-[PSUICarrierSpaceManager capabilities]+260` | Cellular / `CommCenter` dependency |
| 11 | **P2** | **`WidgetRenderer_Default` RenderBox `184.56 s` pipeline build & background GPU abort** | `184.559640 s` compile, `3x` `kIOGPUCommandBufferCallbackErrorBackgroundExecutionNotPermitted`, `3x <Fault>` `command buffer error: 124/125/126, 2, 7` | **New (undiscovered)** — cross-check `ui-compositor-flicker` |
| 12 | **P2** | **Open secondary: `libxpc` `Failed to derive connection port; error 0xf`** | `14` lines in 15 s (down from `48` in R5) across `chronod`, `betaenrollmentd`, `SetStoreUpdateService`, etc. | Still open from R5 (`mach_port_construct`) |
| 13 | **P3** | **`$JB/usr/bin/ls` & `$JB/usr/bin/cat` fail with `ENOENT` on `/var/mobile/Library/...` & `/private/var/MobileAsset/...`** | Shell glob and stock `/bin/ls` / `/bin/cat` succeed on the exact same paths | Bootstrap/RootHide tooling issue |
| 14 | **P3** | **Daemon/policy hygiene items** | `runningboardd` rejecting `SpringBoard` launch entitlement (`1x`); `mmaintenanced` missing `/private/var/hardware/dramecc/memory_errors.db`; `tccd` `UserEventAgent` non-bundle `kTCCServiceMicrophone`; `NewsToday2` Biome `allowedClasses` fault + `NewsScoringService` `noContainer` fault; `us.diatr.shshd` exit `1` (missing `.jbroot` prefix on `argv[1]`); `com.apple.webinspectord` exit `1` | Secondary / low priority |

*(Cross-track reports also seen on the `17:35` boot and NOT duplicated here: `Weather` 2x and `com.apple.MapKit.SnapshotService` 2x crashing in `VectorKit: ggl::MetalResourceManager::newTexture` — owned by `maps-weather-findmy`; `ResetCounter-2026-12-19-173523.ips` `Boot faults: wdog,reset_in1`, `Boot failure count: 1`, `Boot stage: 0x0`.)*

---

## 2. Detailed Findings, Evidence, and Proposed Architectural Fixes

### 2.1 [P0] `AGXMetalA12` (`22H390`) -> `IOGPU` (`24B156`) `IOGPUMetalTexture` `argsSize=0x68` ABI Abort

- **Live crash evidence (current `17:35` boot, 5 distinct processes, 7 `.ips` reports):**
  - `Games-2026-12-19-175548.ips`, `Games-2026-12-19-175554.ips` (`com.apple.SwiftUI.prepare-image`)
  - `Photos-2026-12-19-173923.ips` (`com.apple.CMPhoto.jfifhw.workerQueue`)
  - `Preferences-2026-12-19-180344.ips`, `Preferences-2026-12-19-180354.ips` (`com.apple.avatarkit.AVTStickerGenerator`)
  - `mediaanalysisd-2026-12-19-181552.ips` (`com.apple.mediaanalysis.VCPImageManager.transcodeQueue`; `launchctl` exit `-6`, restarted PID `8182 -> 10405` during this audit)
  - `videocodecd-2026-12-19-180538.ips` (`com.apple.videotoolbox.pixeltransfer`; `launchctl` exit `-6`, `runs = 2`)
- **Identical crash stack across all 7 reports:**
  ```text
  Metal:       MTLReportFailure.cold.1+48
  Metal:       MTLReportFailure+836
  IOGPU:       -[IOGPUMetalTexture initWithDevice:descriptor:iosurface:plane:field:args:argsSize:].cold.4+36   (off 0x2a544)
  IOGPU:       -[IOGPUMetalTexture initWithDevice:descriptor:iosurface:plane:field:args:argsSize:]+1536        (off 0x8454)
  AGXMetalA12: <redacted>+308                                                                                (off 0x40e46c)
  CoreVideo:   CVMTLTextureCreate+472
  CoreVideo:   CVMetalTextureCacheCreateTextureFromImage+220
  ```
- **Static binary evidence (`donor-overlay/System/Library/Extensions/AGXMetalA12.bundle/AGXMetalA12`, `4,985,568` B from `22H390`):**
  At `0x40e410..0x40e46c`, `22H390` `AGXMetalA12` zeroes a `0x68`-byte stack buffer and calls `objc_msgSendSuper2` with selector `initWithDevice:descriptor:iosurface:plane:field:args:argsSize:` and hardcoded `argsSize = 0x68`:
  ```arm64
  0x40e444: mov  w8, #0x68
  0x40e448: str  w8, [sp]
  0x40e44c: add  x0, sp, #0x20       ; objc_super
  0x40e450: add  x7, sp, #0x30       ; &args (0x68 bytes)
  ...
  0x40e468: bl   0x462ac0            ; objc_msgSendSuper2
  0x40e46c: cbz  x0, 0x40e4dc        ; exact return address in Games/videocodecd/mediaanalysisd
  ```
  A sibling call at `0x40e29c` also passes `mov w8, #0x68`.
- **Root cause:** Running `22H390` `AGXMetalA12` directly atop `24B156` `IOGPU.framework` mismatches the expected `args`/`argsSize` contract (or validation predicate) in `-[IOGPUMetalTexture initWithDevice:descriptor:iosurface:plane:field:args:argsSize:]`, causing `.cold.4` -> `MTLReportFailure` -> `SIGABRT` whenever `CoreVideo` (`CVMetalTextureCacheCreateTextureFromImage`) creates a Metal texture over an `IOSurface`.
- **Exact proposed fix (needs one targeted DSC check of `24B156` `IOGPU+0x8454` / `+0x2a544` before writing code):**
  1. Disassemble `24B156` `IOGPU` `-[IOGPUMetalTexture initWithDevice:descriptor:iosurface:plane:field:args:argsSize:]` (and `.cold.4`) from the OS DMG (`141-09290-223.dmg`) to capture the exact assertion string and `args` struct layout delta relative to `22H390` (`0x68` bytes).
  2. Fix at the owning layer — either a semantic `AGXMetalA12` binary reconstruction/patch in `scripts/hybrid_*` (preferred over runtime swizzling, zero PPL issues) or a marker-gated pure-C interpose/bridge if strictly necessary — translating `args` and `argsSize` (and any new fields) cleanly. **Do not** suppress `MTLReportFailure`.
- **Why this matters:** Single fix likely resolves **Games launch crash, Photos `CMPhoto` crash, Settings `AVTStickerGenerator` crash, `mediaanalysisd` crash-loop, and `videocodecd` crash-loop** simultaneously.
- **Status of `24B156` `IOGPU` disassembly:** **Unverified** in this read-only audit because `141-09290-223.dmg` is not currently mounted under `/Volumes/`.

---

### 2.2 [P0] ANE / Espresso Compilation Failure (`status=-2`, `ANE device not open`)

- **Live syslog evidence (`15 s` capture, `3,241` `<Error>` lines — 79% of all errors on the device!):**
  - `mediaanalysisd`: **`2,015` errors** (`307x` `[Espresso::handle_ex_plan] exception=<private> status=-2`, `188x` without status, `154x`/`153x`/`153x` `SensitiveContentAnalysisML` encoder load failures `engine: 5/0/10007`, `153x` `SCMLHandler.init Code=4`, `153x` `VCPObjectPool failed to allocate object`, `153x` safety analysis failed, `134x` `SCMLHandler (Type GV)`, `20x` `VNImageRequestHandler::performRequests` `Vision Code=9`, `20x` SceneNet failed, `19x` IVS failed, `15x` Blur failed, `100x` `[VCPAutoBugCapture]` failed).
  - `ANECompilerService`: **`692` errors** (`173x` `Espresso status=-2`, `173x` `[_ANEEspressoIRTranslator -translateModelAt:<private> key=<private> outputPath:<private>] FAILED: Error Domain=com.apple.appleneuralengine.espresso Code=-2`).
  - `aned`: **`534` errors** (`173x` `Compilation failed: ... com.apple.appleneuralengine.espresso Code=-2`, `173x` `Model load failed`, `15x` `ANE device not open`).
- **Key discriminating observation:** In the same `mediaanalysisd` stream, `cp=65552` (`0x10000`, CPU/MPS) **succeeds** (`espresso_plan_add_network ... cp=65552 Completed`), while `cp=65568` (`0x10010`, ANE) **fails every single time** in `ANECompilerService`.
- **Live `ioreg` & `kc24.bin` comparison:**
  - `H11ANE` (`com.apple.driver.AppleH11ANEInterface`, `ane,t8020`) is active with `"FirmwareLoaded" = Yes`, and `mapper-ane` has an open user client from `pid 526, ANECompilerServi`.
  - Live `DeviceProperties`: `ANECPUSubType=1`, `IsInternalBuild=No`, `ANEVersion=17`, `ANEMinorVersion=17`, `ANEHWBoardType=1`, `ANEHWBoardSubType=0`, `NumANECores=8`, `TypeANEArchitectureTypeStr="h11"`.
  - `kc24.bin` (`24B156`) defines two `ANEDeviceProperty*` keys absent on live `22H390` `H11ANE`: **`ANEDevicePropertyBondedModeSupported`** and **`ANEDevicePropertyNumANEs`**.
  - `24B156` targets A13+ (`h12`+); `22H390` is A12 (`h11`).
- **Unverified hypothesis:** Either (a) `24B156` `ANECompilerService` / `Espresso` dropped `h11` IR translation support (`status=-2`), (b) `ANECompilerService` fails reading the missing `ANEDevicePropertyNumANEs` / `ANEDevicePropertyBondedModeSupported` properties or a `H11ANEInUserClient` ABI mismatch, or (c) `mediaanalysisd` loops because `H11ANE` fails compilation and falls back poorly.
- **Smallest discriminating test & proposed fix:**
  1. Capture unredacted `ANECompilerService` / `Espresso` exception message (or disassemble `-[_ANEEspressoIRTranslator translateModelAt:key:outputPath:]` and `ANEDeviceInfo` in `24B156` DSC) to separate missing `ANEDeviceProperty*` keys vs dropped `h11` backend vs kernel userclient mismatch.
  2. If it is missing `24B156` IORegistry properties (`ANEDevicePropertyNumANEs = 1`, `ANEDevicePropertyBondedModeSupported = false`), publish them semantically in a hybrid `H11ANEIn` kernel resolver (mirroring `KernelHybridBatteryPackResolver`).
  3. If `24B156` `ANECompilerService` removed `h11` compiler support entirely, restore the `22H390` ANE compiler/runtime component or cleanly route `Espresso` away from `h11` ANE compilation in the hybrid bundle (zero silent errors, unblocks `mediaanalysisd`, Photos Scene/Blur/Safety, and likely `Measure` ARKit).

---

### 2.3 [P1] `PosterBoard` Crash-Loop in `MPSImage` / `CIAreaAverageProcessor`

- **Live crash evidence:** **7 crashes** on `17:35` boot (`PosterBoard-2026-12-19-180215.ips` .. `180256.ips`, `launchctl` `PosterBoard` `- -9`).
- **Identical stack (offsets `0x2978` or `0x29b4` inside `MPSImage`):**
  ```text
  Metal:     MTLReportFailure.cold.1+48
  Metal:     MTLReportFailure+836
  MPSImage:  +0x2978 (or +0x29b4)
  CoreImage: +[CIAreaAverageProcessor processWithInputs:arguments:output:error:]+752
  CoreImage: __75+[CIImageProcessorKernel applyWithExtent:inputs:arguments:tileRects:error:]_block_invoke_2+1800
  CoreImage: CI::MetalContext::render_intermediate_node(...)
  ```
- **Proposed next step & fix:** Disassemble `24B156` `MPSImage` at `+0x2978` / `+0x29b4` (when `141-09290-223.dmg` is mounted) to read the exact `MTLReportFailure` message. Almost certainly a `22H390` `AGXMetalA12` capability/descriptor mismatch with `24B156` `MPSImage` (e.g., missing `MTLDevice` method/feature flag or `MPS` shader pipeline failure against `AGXMetalA12`). Fix at the `AGXMetalA12` / hybrid GPU compatibility layer alongside §2.1, then re-test wallpaper editing in `PosterBoard`.

---

### 2.4 [P1] `Measure` Crash-Loop in `ARKitCore: -[ARSISemanticSegmentationTechnique _prepareOnce:]`

- **Live crash evidence:** **3 crashes** on `17:35` boot (`Measure-2026-12-19-180520.000.ips`, `180520.ips`, `180522.ips`).
- **Stack:**
  ```text
  libsystem_c.dylib: abort+148
  ARKitCore:         -[ARSISemanticSegmentationTechnique _prepareOnce:]+1616
  ARKitCore:         -[ARMLImageProcessingTechnique prepare:]+144
  ARKitCore:         -[ARParentTechnique prepare:]+228
  ARKitCore:         __53-[ARSession _updateSessionWithConfiguration:options:]_block_invoke+60
  ```
- **Likely cause (unverified without `ARKitCore` disassembly):** `ARSISemanticSegmentationTechnique` is an `ARMLImageProcessingTechnique` subclass that loads an Espresso/ANE semantic-segmentation model during `_prepareOnce:`; it is very likely aborting as a direct consequence of §2.2 (`ANECompilerService` / `Espresso status=-2`).
- **Discriminating test:** Disassemble `ARKitCore+0x8a1a4` (`-[ARSISemanticSegmentationTechnique _prepareOnce:]+1616`) and re-test `Measure` immediately after fixing §2.2.

---

### 2.5 [P1] `Runner` (`notes.3u`) ObjC/Pointer-Tag Corruption (New Reproducer of Open Corruption Class)

- **Live crash evidence (`bundle`: `notes.3u`, Flutter app, injected with `lhook`, `systemhook.dylib`, `l8hybrid27.dylib`, `roothideinit.dylib`, `libinjector.dylib`, `libroothide.dylib`, `l8files.dylib`):**
  1. `Runner-2026-12-19-174304.ips`: `SIGSEGV` at `0x7000000002098333 -> 0x0000000002098333 (possible pointer authentication failure)` inside `libsystem_platform.dylib:_platform_strcmp` <- `libobjc.A.dylib:protocol_conformsToProtocol_nolock` <- `FrontBoardServices:_realizeSettingsExtension`.
  2. `Runner-2026-12-19-175900.ips`: `SIGSEGV` at `0x680000000209fad4 -> 0x000000000209fad4 (possible pointer authentication failure)` inside `libobjc.A.dylib:_mapStrHash` <- `NXMapGet` <- `getProtocol` <- `FrontBoardServices:_realizeSettingsExtension`.
  3. `Runner-2026-12-19-175858.000.ips`: `SIGABRT` (`OBJC:1`) `_objc_fatal` inside `libobjc.A.dylib:getMethodNoSuper_nolock` <- `UIFoundation:UINibDecoderDecodeObjectForValue`.
  4. `Runner-2026-12-19-175858.ips`: `SIGSEGV` at `0x1` inside `libobjc.A.dylib:objc_release_x8` <- `UIFoundation:-[UINibDecoder dealloc]`.
- **Significance:** The `0x48..0x70` high-byte corruption (`0x70000000...`, `0x68000000...`) matches prior-boot `Discord-2026-12-19-150427.ips` (`far=0x4800000001eeb6da`) and `AegirPoster-2026-12-19-134444.ips` (and `Runner` crashes inside `FrontBoardServices:_realizeSettingsExtension` + `UINibDecoder` in pure Apple code!).
  - Notice `0x70`, `0x68`, `0x48` in bits `[63:56]` are **exact 8-bit Objective-C/ARC/ISA or Swift/tagged/ARM64e PAC/TBI pointer upper bytes** or heap corruption / `NSObject`/shared-region/dylib mismatch.
  - Because `Runner` carries `systemhook.dylib`, `roothideinit.dylib`, `libinjector.dylib`, `libroothide.dylib`, and `l8files.dylib` in addition to `l8hybrid27.dylib`, the **smallest discriminating test** is launching `Runner` (or `notes.3u`) with tweak/RootHide injection disabled (stock pass-through) vs enabled to rule in/out `libroothide`/`libinjector`/`l8files` versus a `22H390`-kernel / `24B156`-`libobjc` issue (e.g., `l8hybrid27` is pure C and does not touch ObjC, whereas `libobjc` relative method lists / `shared_region` / PAC keys or `l8files`/RootHide could).

---

### 2.6 [P1] `com.apple.gpsd` Crash/Restart Loop (`last exit code = 255`)

- **Live evidence:** `launchctl print system/com.apple.gpsd` reports `runs = 15`, `last exit code = 255`, `pid = 8136`, `program = /usr/libexec/gpsd`.
- **Note:** `locationd` itself has `0` errors in the 15 s capture and `0` new crashes on the `17:35` boot (all `26` `locationd` `.ips` files are from `09:52..14:05`).
- **Next step & fix:** Capture `idevicesyslog` filtered on `gpsd` while restarting `gpsd` (or inspecting `com.apple.gpsd` exit reason) to distinguish missing GNSS/baseband transport (`AppleEmbeddedI2CGPS`/PCIe/DeviceTree) vs `24B156` `gpsd` <-> `22H390` kernel/IORegistry mismatch. Coordinate with `maps-weather-findmy`.

---

### 2.7 [P2] `chronod` (`QuartzCore: query_displays()`) `SIGABRT`

- **Live evidence:** `chronod-2026-12-19-173549.ips` (`37 s` after `17:35:12` boot!), `launchctl` `268 -6 com.apple.chronod` (`runs = 2`). Historically **19x** `chronod`, **16x** `replicatord`, **14x** `contextstored`, **3x** `healthappd`, **1x** `callservicesd` — **53 total crashes** with the exact same stack:
  ```text
  QuartzCore: query_displays()+1772
  QuartzCore: ensure_displays()+160
  QuartzCore: +[CADisplay displays]+36
  UIKitCore:  -[_UIScreenInitialDisplayConfigurationLoader initialDisplayContext]+104
  UIKitCore:  +[UIScreen initialize]+124
  ```
- **Root cause hypothesis:** Early-boot race (or `backboardd` restart window — notice historical `09:53..10:15` bursts match `backboardd` crashes!) where `QuartzCore` `query_displays()` calls `abort()` when `backboardd` / `WindowServer` has not yet registered a display service.
- **Proposed fix:** Check `QuartzCore+0x102ea0` (`query_displays()+1772`) in `24B156` DSC to confirm the exact abort condition (missing display Mach port vs `IOMFB` property mismatch) and verify whether fixing `backboardd` stability + early-boot ordering eliminates the `53`-crash family.

---

### 2.8 [P2] `iconservicesagent` `EXC_GUARD` `os_fault` (Transparent Flattened Icon)

- **Live evidence:** **5 reports** on `17:35` boot (`ExcUserFault_iconservicesagent-2026-12-19-173657.ips` .. `174326.ips`), `bug_type=308`, `EXC_GUARD / GUARD_TYPE_USER / LIBSYSTEM code 5`, `os_fault`:
  `Flattened representation is seemingly a fully transparent image: %@`
- **Significance:** Likely linked to icon rendering / `IOSurface` / `AGXMetalA12` / `CoreVideo` (§2.1) or missing `com.apple.IconsCache` (directory did not exist under `/var/mobile/Library/Caches/com.apple.IconsCache/`). Cross-check with `thumbnails-iosurface-img` after fixing §2.1.

---

### 2.9 [P2] `AppleSmartBatteryPack` / `bank[0]` & `VirtualTemperature` Mismatch

- **Live evidence:**
  - `dasd`: **`50` `<Error>` lines / 15 s**: `VirtualTemperature unavailable across all AppleSmartBatteryPack nodes`, plus `1x` `Unable to get valid battery temperature from AppleSmartBattery`.
  - `powerd`: `_readPackAndBankBatteryData: bank[0] not found in IORegistry (bankCount=1)`.
  - Live `ioreg -r -c AppleSmartBattery` shows `AppleSmartBattery` **already has** `"Temperature" = 3529` and `"VirtualTemperature" = 3509` (and `AppleBatteryAuth` has `"PackIndex" = 0`), while `KernelHybridBatteryPackResolver` (`86` records active in `boot-kernel.json`) injected `"AppleSmartBatteryPack"` as a superclass of `AppleSmartBattery` and `"ID" = 0` on `AppleSmartBattery`.
- **Root cause hypothesis:** `24B156` `powerd` `_readPackAndBankBatteryData` likely queries a separate `bank[0]` property/key or child structure (e.g. `Bank` / `BankCount` / `PackID` or direct class name vs superclass), and `dasd` expects `VirtualTemperature` in the `AppleSmartBatteryPack` schema/key format it probes (note `"VirtualTemperature" = 3509` IS present on `AppleSmartBattery`!).
- **Proposed fix:** Disassemble `24B156` `powerd` `_readPackAndBankBatteryData` and `dasd`'s `VirtualTemperature unavailable across all AppleSmartBatteryPack nodes` caller; extend `KernelHybridBatteryPackResolver` only with the exact missing property/class key(s) rather than loosening any guards.

---

### 2.10 [P2] `Preferences` `0x8BADF00D` 10 s Watchdog in `SettingsCellularUI`

- **Live evidence:** `Preferences-2026-12-19-173754.ips` (3x all-time) — `FRONTBOARD 0x8BADF00D`, `scene-update watchdog transgression ... 10.00 seconds` on main thread:
  `SettingsCellularUI: -[PSUICarrierSpaceManager capabilities]+260` -> `_dispatch_semaphore_wait_slow` -> `semaphore_wait_trap`.
- **Root cause:** Opening Cellular settings synchronously blocks the main thread waiting on a `CommCenter` / carrier-space XPC reply (note `CommCenter` logs `SliceManager empty`). Known cellular/baseband gap on hybrid iOS 27; worth verifying whether `CommCenter` hangs answering `carrierSpaceCapabilities`.

---

### 2.11 [P2] `WidgetRenderer_Default` RenderBox `184.56 s` Pipeline Compile & GPU Faults

- **Live evidence (`syslog_r6.txt`):**
  - `WidgetRenderer_Default(RenderBox)[7875] <Error>: building pipeline primitive_image-<private> took 184.559640 seconds` (and `1.029920 seconds`).
  - `3x` `Execution of the command buffer was aborted due to an error during execution. Insufficient Permission (to submit GPU work from background) (00000006:kIOGPUCommandBufferCallbackErrorBackgroundExecutionNotPermitted)`.
  - `3x <Fault>` `WidgetRenderer_Default(RenderBox)[7875] <Fault>: command buffer error: 124, 2, 7, no debug info`.
- **Proposed fix:** Check whether `RenderBox` / `Metal` pipeline caching fails to persist (`default.pipelinelib/` empty per R5 thumbnails report) or `AGXMetalA12` takes 184 s to compile a `24B156` `RenderBox` shader on demand while RunningBoard revokes background GPU permission. Cross-check with `ui-compositor-flicker` and `AGXMetalA12` (§2.1 / §2.3).

---

### 2.12 [P2] Open Secondary From Round 5: `libxpc` `Failed to derive connection port; error 0xf`

- **Live evidence:** `14` `<Notice>` lines in 15 s (down from `48` in R5) across `chronod`, `betaenrollmentd`, `SetStoreUpdateService`, etc.
- **Status:** Still open from `docs/research/2026-12-19-hybrid27-round5-system-audit.md` §5.1 (`mach_port_construct` `0xe00`/`0xf000` in `22H390` vs `0x1fc00` in `24B156`). Needs dedicated kernel callee tracing before modifying IPC port flags.

---

### 2.13 [P3] Bootstrap `$JB/usr/bin/{ls,cat}` Returning `ENOENT` on System `/var` Paths

- **Live evidence:**
  - `$JB/usr/bin/ls -la /var/mobile/Library/Logs/CrashReporter` -> `ls: cannot access '/var/mobile/Library/Logs/CrashReporter': No such file or directory` (same for `/private/var/mobile/Library/Logs/CrashReporter`, `/Library/Logs/CrashReporter/`, `/var/mobile/Library/Spotlight/`, `/private/var/MobileAsset/AssetsV2/locks/com.apple.UnifiedAssetFramework/`).
  - `$JB/usr/bin/cat /var/mobile/Library/Spotlight/CoreSpotlight/.../errorFile1` -> `No such file or directory`.
  - Shell glob expansion AND stock `/bin/ls` and `/bin/cat` succeed on all of those exact paths (finding `539` `.ips` files, all Spotlight dirs, and `com.apple.linguisticdata`).
- **Root cause hypothesis:** RootHide path-rewriting/redirection inside `$JB/usr/bin/*` (`coreutils`) or `libroothide` mishandles those `/var` paths or fails when invoked from a root SSH shell without expected RootHide env/sandbox setup.
- **Proposed fix:** Inspect `$JB/usr/bin/ls` linkage (`otool -L`) and RootHide path-redirection config (`app-env-compat-capcut` / bootstrap owner); ensure host/device scripts use explicit stock `/bin/ls`/`/bin/cat` or fix RootHide CLI `libroothide` behavior.

---

### 2.14 [P3] Other Observed Secondary Errors

- **`runningboardd[35]`:** `Rejecting launch request because [osservice<com.apple.SpringBoard>:370] is not entitled to launch processes` (1x in 15 s) — check SpringBoard entitlements / `com.apple.runningboard.launchprocess` on `24B156` + `l8hybrid27` / launchd context.
- **`mmaintenanced[8318]`:** `open(/private/var/hardware/dramecc/memory_errors.db) - No such file or directory` -> `Failed to create database file: 14` (directory `/private/var/hardware/dramecc/` does not exist on `d331pap`). Benign unless `mmaintenanced` retries aggressively.
- **`tccd[50]`:** `IDENTITY_ATTRIBUTION: Refusing executable path (/usr/libexec/UserEventAgent) which is not a bundle` -> `Unable to construct an identity to kTCCServiceMicrophone`. Worth cross-checking with `audio-playback-capture` (only 1 hit in 15 s, likely minor).
- **`NewsToday2` & `NewsScoringService`:** `NewsToday2` logs `BiomeStorage <Fault>: Event class '<private>' missing from NSKeyedUnarchiver allowedClasses` + `Data type not yet set for stream homeScreen / blendingUIHomeScreen` (downgrade/Biome schema drift from prior `22H390` data). `NewsScoringService` logs `Failed to load container flags ... error=flagsMissing` + `<Fault>: Unable to build and call subgraph computation: noContainer`.
- **`us.diatr.shshd`:** `last exit code = 1`, `runs = 1`. Plist invokes `$JB/bin/sh /usr/libexec/shshd-wrapper` without the `.jbroot-*` prefix on `argv[1]`. (Third-party tweak plist issue, not Liter8 core.)
- **`com.apple.webinspectord`:** `state = not running`, `runs = 1`, `last exit code = 1` (`/System/Cryptexes/App/usr/libexec/webinspectord`). Likely expected when Safari Web Inspector is off/no remote debugger attached, or missing cryptex/lockdown hook; low priority.
- **Expected `MNT_CPROTECT` absence:** `webbookmarksd` `volume does not support data protection, stripping SQLITE_OPEN_FILEPROTECTION_* flags` (2x), `personaAttributesForPersonaType` `EPERM` across `NewsToday2`, `NewsScoringService`, `ASPCarryLog`, `mmaintenanced` (known).

---

## 3. Round 5 Fixes Verified Healthy on Round 6 (`17:35:12` Boot)

Comparing Round 5 (`docs/research/2026-12-19-hybrid27-round5-system-audit.md`) against Round 6 live measurements:

| Area | Round 5 Baseline | Round 6 Live (`17:35` boot) | Verdict |
| --- | --- | --- | --- |
| Spotlight (`searchd`) | `128` err / 15 s; all 4 indexes failed creation | **`0` err / 15 s**; `0.indexIds` (`34,592` B), `0.indexArrays` (`1.47 MB`), `live.0.indexIds` (`131,072` B), `live.0.indexArrays` (`6.29 MB`) actively updating at `18:20-18:21` (stale `17:35` `errorFile1/2` are initial creation probes) | **FIXED** (`KernelHybridVMFlagsResolver`) |
| `assetsd` index drop loop | `177` err / 15 s | **`0` err / 15 s** | **FIXED** |
| `maild` Spotlight index | `2` err / 15 s (`-1000`) | **`0` err / 15 s** | **FIXED** |
| `coreduetd.cpu_resource` | `4` reports (`15:13..16:34`) | **`0` new reports** since `17:35` boot | **FIXED** |
| `bluetoothd` crash-loop | `18` crashes, `81` err / 15 s | **Alive (`runs = 1`, never exited), `0` err / 15 s** | **FIXED** |
| `backboardd` `IOSurfaceQueryTransactionList` | `580` faults / 15 s | **`0` faults / 15 s** | **FIXED** |
| `mDNSResponder` `mStatus: -65537` | `36` err / 15 s | **`0` err / 15 s** | **FIXED** |
| `mapssyncd` CoreData `134100` | `49` err / 15 s | **`0` err / 15 s** | **FIXED** |
| `com.apple.linguisticdata` lock dir | Missing (`NoSharedLock 6582`) | **Present** (`atomic_instance_latest.locker` symlink created `17:37`) | **FIXED** |
| `nw_channel_create_with_attributes` SIGTRAPs | ~200+ `.ips` (`13:29..14:43`) | **`0` new reports** since `17:35` boot | **FIXED** |

---

## 4. Scoped Subsystem Table (15 s Round 6 Live Syslog)

| Subsystem | Total / Err / Fault | Live State & Notes |
| --- | ---: | --- |
| `SpringBoard` | 193 / 0 / 0 | Alive (pid `370`, prior exit `-9`); `1x` `runningboardd` launch-entitlement reject |
| `backboardd` | 114 / 0 / 0 | Alive (pid `72`); zero `IOSurfaceQueryTransactionList` faults |
| `CommCenter` | 39 / 1 / 0 | Alive (pid `106`); `1x` `SliceManager empty`; `Preferences` Cellular watchdog (§2.10) |
| `apsd` | 27 / 0 / 0 | Alive (pid `177`); 0 errors |
| `imagent` / `identityservicesd` | 0 / 0 / 0 | Alive (pids `82` / `65`); 0 errors, 0 new crashes |
| `searchd` / `maild` / `assetsd` | 2,199 / 0 / 0; 33 / 0 / 0; 21,302 / 0 / 0 | Healthy, actively indexing |
| `mediaanalysisd` / `aned` / `ANECompilerService` | 30,768 / 2,015 / 0; 9,406 / 534 / 0; 5,150 / 692 / 0 | **P0 ANE/Espresso `status=-2` + `AGXMetalA12` SIGABRT (`runs = 3`)** |
| `photoanalysisd` | 34 / 0 / 0 | Alive (pid `447`); 0 errors in window |
| `videocodecd` | — | **`launchctl` exit `-6` (`runs = 2`, `AGXMetalA12` SIGABRT)** |
| `chronod` | 311 / 0 / 0 | Alive (pid `268`, `runs = 2`, prior exit `-6` `query_displays()`) |
| `WidgetRenderer_Default` | 171 / 12 / 3 | **`184.56 s` RenderBox pipeline build, background GPU abort, 3x Fault** |
| `calaccessd` / `dataaccessd` / `contactsd` | 0 / 0 / 0 | Alive (pids `167` / `577` / `175`) |
| `securityd` / `keybagd` / `AuthenticationServices` / `passwordbreachd` | 0 / 0 / 0 | Alive (`keybagd` pid `646`, prior exit `OS_REASON_JETSAM`) |
| `bluetoothd` / `sharingd` | 239 / 0 / 0; 19 / 0 / 0 | Alive, healthy in window |
| `powerd` / `dasd` | 40 / 1 / 0; 1,062 / 53 / 0 | **`bank[0]` not found + `50x` `VirtualTemperature` unavailable (§2.9)** |
| `gpsd` / `locationd` | 0 / 0 / 0; 1,791 / 0 / 0 | **`gpsd` crash-looping (`runs = 15`, exit `255`, §2.6)** |
| `wifid` | 973 / 32 / 0 | Alive (pid `56`); `LQM-WiFi` zero-traffic telemetry error lines |
| `audiomxd` | 94 / 1 / 0 | `1x` `RemoteIOServer.cpp:645` init error (owned by `audio-playback-capture`) |
| `cameracaptured` / `replayd` | 18 / 0 / 0; 46 / 0 / 0 | Alive (owned by `camera-isp-video` / `screen-recording-av`) |
| `MobileSafari` / `WebKit` / `webbookmarksd` | — / 4 / 0 | `webbookmarksd`: missing password-icons dir + SQLite data-protection strip |

---

## 5. Full All-Time `.ips` Inventory Summary (`539` Files, `128` Distinct Signatures)

- **Current `17:35` boot (`29` files, `17` signatures):** `PosterBoard` `7x` (`MPSImage`/`MTLReportFailure`), `iconservicesagent` `5x` (`EXC_GUARD` transparent icon), `Measure` `3x` (`ARKitCore` `_prepareOnce:`), `Games` `2x` (`IOGPUMetalTexture`), `Preferences` `2x` (`IOGPUMetalTexture`), `Weather` `2x` (`VectorKit::newTexture`), `MapKit.SnapshotService` `2x` (`VectorKit::newTexture`), `Photos` `1x` (`IOGPUMetalTexture`), `Preferences` `1x` (`0x8BADF00D` Cellular), `ResetCounter` `1x` (`wdog,reset_in1`), `Runner` `4x` (`libobjc` / PAC / nib decoder), `chronod` `1x` (`query_displays`), `mediaanalysisd` `1x` (`IOGPUMetalTexture`), `videocodecd` `1x` (`IOGPUMetalTexture`).
- **Dominant pre-`17:35` signatures (all zero new occurrences since `17:35`):** `nw_channel_create_with_attributes` `SIGTRAP` across ~30 daemons (`13:29..14:43`), `WeatherPoster` `23x` (`14:37`), `bluetoothd` `18x` (`14:32`), `identityservicesd` `18x` (`14:32`), `backboardd` `17x` (`10:15`), `locationd` `17x`+`7x`+`2x` (`11:22..14:05`), `replicatord` `16x` / `contextstored` `14x` (`query_displays`, `10:15`), `MTLCompilerService` `8x`+`3x` (`10:15`), `SiriSearchFeedback` `25x` (`22H390`), `fileproviderd` `17x` (`22H390`), `usermanagerd` `13x` (`22H390`).
- *(Sensitivity check: all UDIDs, ECIDs, serial numbers, panel serials, and pairing/ticket material were excluded from this report.)*

---

## 6. Unverified Items & Next Actions for Coordinator

1. **Mount/inspect `24B156` OS DMG (`141-09290-223.dmg`) DSC** (not mounted during Phase 1; not touched by this read-only audit) to disassemble:
   - `IOGPU` `-[IOGPUMetalTexture initWithDevice:descriptor:iosurface:plane:field:args:argsSize:]` & `.cold.4` (unifies §2.1 across `Games`, `Photos`, `Preferences`, `mediaanalysisd`, `videocodecd`).
   - `MPSImage +0x2978/+0x29b4` (§2.3 `PosterBoard`).
   - `ARKitCore +0x8a1a4` (§2.4 `Measure`) + `_ANEEspressoIRTranslator` / `ANEDeviceInfo` (§2.2 `ANE`).
   - `QuartzCore +0x102ea0` (`query_displays`, §2.7 `chronod`).
   - `powerd` `_readPackAndBankBatteryData` & `dasd` `VirtualTemperature` caller (§2.9).
2. **Discriminating live test for §2.5 (`Runner`):** launch `notes.3u` with RootHide/tweak injection disabled vs enabled.
3. **Discriminating live test for §2.6 (`gpsd`):** capture `idevicesyslog` filtered on `gpsd` across a restart of `com.apple.gpsd`.
