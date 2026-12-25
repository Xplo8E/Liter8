# Hybrid iOS 27.2.1 (`24B156`) on `22H390` A12 (`iPhone11,6` / `d331pap`) — Round 7: Media & Hardware Sensor Subsystems Audit

- **Date:** 2026-12-19
- **Agent:** `media-hw`
- **Target:** `iPhone11,6` (`D331pAP`, A12 T8020) running `24B156` (iOS 27.2.1) userland on `22H390` (`xnu-11417.140.69.706.66~1/PATCHED_ARM64_T8020`, `Darwin 24.6.0`)
- **Live Boot Audited:** `Sat Dec 19 19:39:52 2026` (~`2h59m` uptime at audit time, load average `2.25–2.65`, screen locked `UI(Lock)`)
- **Repo `HEAD` Audited:** `96fc7e0`
- **Constraints Respected:** strictly read-only SSH via `tools/sshdev` (note: plain `sshpass` returned `Permission denied` against Dropbear; `tools/sshdev` uses `askpass-sshpass` cleanly), read-only `idevicesyslog` captures (`10 s` + `8 s` = `20,257` lines), zero device/code modifications, zero temporary files written to device, zero ECIDs/UDIDs/serials/`MfgData`/UIDs/nonces/credentials printed.

---

## 1. Executive Summary Matrix

| Subsystem | Status | Evidence Level | Summary / Exact Root Cause |
| --- | --- | --- | --- |
| **1a. Camera Hardware, ISP, & Board Assets** | **DEGRADED** *(live capture **UNVERIFIED**)* | Live `ioreg` + disk + `syslog` | `AppleH10CamIn` (`FirmwareLoaded=Yes`), `AppleH10PearlCam`, `AppleM2ScalerCSCDriver`, `AppleJPEGDriver` (2 cores), `cameracaptured` (PID 70), `CMCapture.framework/D331p`, `ispane.afpp`, full `DisparityV3.bundle` + `UB.bundle`, and 5 `VideoProcessors/*.bundle/g11p` all live & 0 crashes. Gaps: `D331p/AVCaptureSession.plist` omits `previewQualityAdjustedPhotoFilterRenderingSupported` & `synchronizedStreamsBaseZoomFactorOverrides`; 4 staged camera/video bundles owned by `mobile:staff` and absent from `.liter8-hybrid27-donor.state`; unlocked 1x→2x switch, preview, flash, Portrait, and filters **unverified**. |
| **1b. Hardware Video Encode (`AppleAVE2`, `AppleVideoEncoder`, `AppleMCTF`)** | **UNVERIFIED** *(code contract gaps found)* | Live disk + `ps eww` + source audit | `AppleAVE2Driver` active, `22H390` `AppleVideoEncoder.bundle` (`286a54da...`) & `AppleMCTF.bundle` (`32bc3112...`) deployed, `l8hybrid27.dylib` (`85d262ff...`, with `l8_dlopen`) injected into `videocodecd` (PID 415) & `mediaplaybackd` (PID 558), 0 crashes on this boot. **Risks/gaps:** `device/hybrid27fix/l8hybrid27.c:955-1005` does not interpose `dlsym` to synthesize `AVEEncoderRegister`, does not verify GOT vs DSC `__TEXT_STUBS` reachability for `VideoToolbox`'s `dlopen` call, and has no redirect/verification for `AppleMCTF.bundle`. |
| **2. Audio (`audiomxd`, `VirtualAudio`, HAL, Routing)** | **WORKS** *(playback/mic/BT/VPV **UNVERIFIED**)* | Live `od` + `sha256` + `ioreg` + `18 s` `syslog` | Semantic 9-factory A12 `VirtualAudio` patch (`2a56918`/`f8a216b`) + Round 5 telemetry trampoline + 4-word `getBoardPrefix` cave + `ActuatorSettingsFactory` bitmask `0x7f000000` **confirmed byte-for-byte on live device** (`71bab925...`). `audiomxd` PID 142 (`runs=1`, `l8hybrid27.dylib` injected). `0` `AggregateDevice_CommonBase.cpp:2657` exceptions, `0` `VAD - NULL Output`, `0` `nort`, `0` `AQMEIO_HAL.cpp:1603 Error -1`. Audible speaker/earpiece/mic/BT/`VPV7`-vs-`VPV8` unverified (read-only). |
| **3. Haptics (`hapticd`, Callan AHS, Taptic Engine)** | **WORKS** *(physical pulse **UNVERIFIED**)* | Live `ioreg` + `launchctl` + `od` | `KernelHybridHapticsResolver` (`7f0fe14`) **confirmed live**: `ioreg -r -c AHSFirmwareReadyNotifier` resolves `AHSTemperatureReporter` (`id 0x1000006da`, `registered, matched, active`, created after `AFUFWReceived=68029` ms). `launchctl print user/501/com.apple.audiomxd` shows `"com.apple.audio.hapticd"` **`active = 1`** (was `0` in Round 5). `VirtualAudio` actuator bitmask `0x7f000000` live; 30/30 `D331p/Haptics/` files present; dead `IOServiceMatching` interposer removed from `l8hybrid27.c`. Physical vibration/CoreHaptics unverified (read-only). |
| **4a. GPU & Compositor (`AGXMetalA12`, `IOMFB`, `IOSurface`, `MTLCompiler`)** | **DEGRADED** *(core crash/fault bugs fixed; parity gaps remain)* | Live `ioreg` + CrashReporter + `18 s` `syslog` | `AGXAcceleratorG11P_B0` (`328.5`, `recoveryCount=0`), `AGXMetalA12.bundle`, 3 `MTLCompilerService` PIDs, and `boot-hybrid-sep` (`IOSurfaceShared` map stride + `IOSurfaceTransaction` + `IOMFB` + `IOGPU`) live. **`0` `IOSurfaceQueryTransactionList` faults** (down from `580/15 s` in Round 5) and **`0` `IOGPUMetalTexture.cold.4` / `PosterBoard` / `backboardd` / `SpringBoard` crashes** across 3 h uptime. Residual gaps: (P1) `KernelHybridIOMFBResolver` zeroes `SwapEnd` `[0x352..0x513]` except `0x3f0`/`0x50c..0x50f`; (P2) `QuartzCore/default.metallib` lacks `g11p` slice (`default.pipelinelib/` empty). Active UI flicker visually unverified. |
| **4b. Screen Recording (`replayd`)** | **UNVERIFIED** | Live `launchctl` + `ps eww` | `replayd` PID 2734 running (`runs=4`, prior exits `JETSAM_REASON_MEMORY_LONGIDLE_EXIT`), `lhook:l8hybrid27.dylib` injected, 0 crashes. Active Control Center recording depends on `l8_dlopen` / `AppleVideoEncoder` contract (Section 1.2) and audio capture; not tested interactively. |
| **4c. Thumbnails & QuickLook (`ThumbnailsAgent`, `Files`, `mediaanalysisd`)** | **BROKEN** (`Files` QL) / **DEGRADED** (`mediaanalysisd`) / **UNVERIFIED** (Photos grid) | Live CrashReporter (`21:49`, `22:18`, `22:19`) | `ThumbnailsAgent` PID 2211 running (`0` crashes). **New live defect:** `Files` hit **`0x8BADF00D` watchdog 2x** (`22:18:40`, `22:19:27`) inside `DOCPreviewController` → `-[QLPreviewController reloadData]` → `FPCreateBookmarkableStringFromDocumentURLWithOptions` → sync FileProvider XPC reply. `mediaanalysisd` PID 2242 crashed once (`21:49:44`, `SIGABRT`) with **`__CFReallocationFailed`** in `PHAssetResourceRequest` (OOM, distinct from fixed `.cold.4`). Visual Photos thumbnails & `Preview.app` unverified. |
| **5a. Display, True Tone, Auto-Brightness (`AppleCLCD`, `CoreBrightness`)** | **WORKS** *(toggles **UNVERIFIED**)* | Live `ioreg` + `10 s` `syslog` | `AppleCLCD` (`NormalModeActive=Yes`, `IOMFBBrightnessCompensationEnable=Yes`, `edrScaleinGP=Yes`), `AppleARMBacklight` (`CurrentNits=2`), `AppleSPUCT721` (`ALSSensorType=4`, `UseAABPlugin=Yes`), and `backboardd(CoreBrightness)[2723]` active (0 errors). One early-boot `chronod-194029.ips` aborted at boot+37 s in `+[CADisplay displays]` → `query_displays()` (non-recurring). Interactive True Tone / Auto-Brightness unverified. |
| **5b. Biometrics / Face ID (`biometrickitd.pearl`, `ApplePearlSEPDriver`)** | **BROKEN** *(expected tethered limitation)* | Live `ioreg` + `launchctl` | `biometrickitd` PID 143 running (`runs=1`, `l8hybrid27.dylib` injected, receiving `CoreMotion` pings, 0 crashes), `AppleH10PearlCam` active. `ApplePearlSEPDriver` reports **`PearlSelfTestResult = 35988 (0x8c94)`** (vs prior `33940 = 0x8494`: Savage/Display/DCN/Romeo/FDR unpersonalized flags + additional `0x0800` bit). Non-fatal to boot/UI; Face ID unavailable. *(Note: `coreauthd-194109.ips` crashed once in `l8localauth`'s `l8_daemon_credentialOfType`, unrelated to Pearl HW.)* |
| **5c. Motion, Proximity & HID Sensors (`AppleSPU`, `DevMotion`)** | **WORKS** *(live tilt/prox **UNVERIFIED**)* | Live `ioreg` + `18 s` `syslog` | 15 `AppleSPU` nodes, `AppleProxHIDEventDriver` (`Placement=1`), `AppleSPUCT721`, `AppleSPUSmartCoverDriver`, `AOPTouchHIDDriver`, and `AppleSPUHIDDriver` usages (`65292/1,3,4,5,7,8,21,22`, `32/49`, `65280/3,9,10,255`) all active. `KernelHybridDevMotionResolver` wired in `boot-hybrid-sep`. `0` `Bad device motion report` faults in `18 s` syslog; `CoreMotion` watchdog pings firing. Physical sensor delta unverified. |
| **5d. Battery & Thermal (`AppleSmartBatteryPack`, `VirtualTemperature`, `thermalmonitord`)** | **DEGRADED** *(P2 `bank[0]` error remains)* | Live `ioreg` + `8 s` `syslog` | `powerd` (51), `thermalmonitord` (68), `dasd` (88) running (`runs=1`, `Thermal Level: 0`), 27 `AppleARMPMUTempSensor` + `NAND CH0 temp` + `D331pAP-Info.plist` + `PPM/BatteryModels/D331p/` live. **`KernelHybridBatteryPackResolver` (`7f0fe14`) live**: `AppleSmartBattery` conforms to `AppleSmartBatteryPack`, `"ID"=0`, `"VirtualTemperature"=3159`, `"BatteryData"["VirtualTemperature"]=3150`, `AppleBatteryAuth` `"PackIndex"=0` (`"TrustedBatteryEnabled"=No`, intentionally unmodified). `dasd` `VirtualTemperature unavailable` spam is **gone** (`0` hits). **Open P2:** `powerd` still logs `_readPackAndBankBatteryData: bank[0] not found in IORegistry (bankCount=1)` (`1x` in `8 s`). |

---

## 2. Deployed Runtime & Process Injection Baseline

Confirmed via live `tools/sshdev` (note: RootHide-patched tools under `<jbroot>/usr/bin` require `/rootfs/` for system paths like `/rootfs/var/mobile/...` and `/rootfs/Library/...`, while `/bin/ls` reads real `/`):

- **Device & boot:** `iPhone11,6` / `D331pAP` (`IODeviceTree:/product/unique-model = "D331pAP"`, `product-name = "iPhone XS Max"`), `24B156`, boot time `Sat Dec 19 19:39:52 2026` (`~3 h` uptime).
- **Previous reboot note:** `ResetCounter-2026-12-19-194004.ips` (boot+12 s) recorded `Boot failure count: 1`, `Boot faults: wdog,reset_in1` from the transition into this boot.
- **Markers:** `/private/var/containers/Bundle/Application/.jbroot-<HEX>/{.lhook_autoenable,.lhook_enabled,.liter8-hybrid27,.liter8-localauth,.liter8-roothide-hooks}` and `/usr/lib/{.liter8-hybrid27-pid1,.liter8-hybrid27-trace,.liter8-hybrid27-donor.state}` present.
- **Exact binary hashes verified against repo / Round 6:**
  - `/usr/lib/l8hybrid27.dylib`: `167,984` B, SHA-256 `85d262ff7fe107b82116dd59d584ace807d2e7b65bce35a87c745b3aae7d892b` (exact match to repo `device/hybrid27fix/l8hybrid27.dylib`).
  - `/usr/lib/lhook`: `270,976` B, SHA-256 `e02706b6e02d954fe223fd83d8bffe45cd26da0894e0cec3e369a32e434312a9` (exact match to repo `device/launchdhook/lhook.dylib`).
  - `/Library/Audio/Plug-Ins/HAL/VirtualAudio.plugin/VirtualAudio`: `7,973,072` B, SHA-256 `71bab925e0491462cd6a8b29461d6a361385e05befed0cd44ef2fc286473988e` (Round 6 9-factory patched — verified byte-for-byte in Section 4).
  - `/System/Library/Video/Plug-Ins/AppleVideoEncoder.bundle/AppleVideoEncoder`: `1,543,184` B, SHA-256 `286a54da1de37f51fc78b5cca0bf93f5ba6c0bf39af85d95b7959eebb0596086` (exact unmodified `22H390`).
  - `/System/Library/Video/Plug-Ins/AppleMCTF.bundle/AppleMCTF`: `662,704` B, SHA-256 `32bc31121c4c16b3d01250734039e5ded0800e51fca319620dbe79b0dab04bda` (`22H390`).
  - `/System/Library/VideoProcessors/DisparityV3.bundle/default.metallib`: `155,084` B, SHA-256 `cd67b500d72602fd818abb1036c329fe9a4ae71ac95156da40340ca3548e7264`.
  - `/System/Library/VideoProcessors/UB.bundle/default.metallib`: `1,377,516` B, SHA-256 `d35582879424a289af7b72cf041f465732bc1f98d4c2c1639d4e9a90069839c3`.
  - `/System/Library/Extensions/AGXMetalA12.bundle/AGXMetalA12`: SHA-256 `803d032e8e379fc96e8c5906986080449617299c73ba1205c96813a3286ceaab`.
  - `/System/Library/Extensions/AGXMetalA12.bundle/ds.g11p`: SHA-256 `6cac1a0ee836c57a4a71581d76448c0e3445a7ba93aafb21c278e494523ca698`.
- **`xpcproxy` propagation fix (`20a5795`) confirmed live via `ps eww` (`KERN_PROCARGS2`):**
  - Early-boot daemons now carry `DYLD_INSERT_LIBRARIES=/usr/lib/l8hybrid27.dylib` (previously dropped in Round 5): `powerd` (51), `thermalmonitord` (68), `cameracaptured` (70), `audiomxd` (142), `biometrickitd` (143), `assetsd` (251).
  - Post-`l8boot`/respawned daemons carry `DYLD_INSERT_LIBRARIES=/usr/lib/lhook:/usr/lib/l8hybrid27.dylib`: `videocodecd` (415), `mediaplaybackd` (558), `photoanalysisd` (1858), `ThumbnailsAgent` (2211), `mediaanalysisd` (2242), `MTLCompilerService` (2676, 2738, 2745), `backboardd` (2723), `SpringBoard` (2725), `PosterBoard` (2730), `replayd` (2734).
  - *Note:* `l8hybrid27_scrub_solo_env` (`device/hybrid27fix/l8hybrid27.c:1089-1105`) strips `/usr/lib/l8hybrid27.dylib` in-process for solo-loaded daemons so grandchildren do not inherit it; `KERN_PROCARGS2` confirms it was present at exec time (and `videocodecd` co-loads `lhook`, so it is not scrubbed).

---

## 3. Subsystem 1: Camera, ISP & Video

**Overall Status:** Camera/ISP/assets **DEGRADED**; HW video encode (`AppleVideoEncoder` / `AppleMCTF`) **UNVERIFIED** (with concrete code-contract gaps).

### Live Evidence
- **Kernel drivers (`ioreg`):**
  - `AppleH10CamIn` (`id 0x1000002f2`, `registered, matched, active`): `FirmwareLoaded = Yes`, `ISPFirmwareLinkDate = "Apr 28 2026 - 23:43:43"`, `FrontCameraExpected = Yes`, `BackCameraActive = No`, `FrontCameraActive = No`.
  - `AppleH10PearlCam` (`id 0x10000062c`, `registered, matched, active`).
  - `AppleAVE2Driver` (`id 0x1000002f4`, `registered, matched, active`): `H264EncoderCanDo1080p60 = Yes`, `H264EncoderCanDo4k30 = Yes`, `H264EncoderCanDo422 = Yes`, `H264EncoderCanDo444 = Yes`, `HEVCEncoderCanDo4k30 = Yes`, `HEVCEncoderCanDo4k60 = Yes`.
  - `AppleM2ScalerCSCDriver` (active, full capability dict) and `AppleJPEGDriver` (`id 0x1000002ee`, `AppleJPEGNumCores = 2`).
- **Daemons (`launchctl` / `ps`):**
  - `system/com.apple.cameracaptured`: PID 70, `running`, `runs = 1`, `trampolined = 1`.
  - `system/com.apple.applecamerad`: `not running`, `runs = 2`, `last exit reason = JETSAM_REASON_MEMORY_LONGIDLE_EXIT`.
  - `user/501/com.apple.videocodecd`: PID 415, `running`, `runs = 1`, never exited.
  - `user/501/com.apple.mediaplaybackd`: PID 558, `running`, `runs = 1`, never exited.
  - **Crashes on current boot:** `0` (`videocodecd-2026-12-19-180538.ips` is from the prior Round 5 boot).
- **Syslog (`10 s`):** `cameracaptured(MediaSafetyNet)[70]` reports `UI(Lock) Cam(Cold) Mic(N/A) Pill(Unknown) Kbd(Hidden) CameraException(None) consistency: Consistent`; `0` `AVE_UC_Open` / `AppleAVE2` errors (idle, camera closed).
- **Installed bundles & board assets:**
  - `/System/Library/PrivateFrameworks/CMCapture.framework/D331p/{AVCaptureSession.plist (12,556 B, bplist00), CameraSetup.plist (117,906 B)}`.
  - `/System/Library/Isp/afpp/d331p/ispane.afpp` (`9,445,472` B).
  - `/System/Library/VideoProcessors/DisparityV3.bundle/`: **now complete** (`Info.plist` 814 B, `default.metallib` 155,084 B, `_CodeSignature/CodeResources` 2,467 B, `g11p/{functions,pipelines.desc,pipelines.g11p}`), fixing the Round 6 `scripts/hybrid_board_assets.py` gap (`dd06c11`, `scripts/hybrid_board_assets.py:51-54,93-98`).
  - `/System/Library/VideoProcessors/UB.bundle/`: **now complete** (`Info.plist` 745 B, `default.metallib` 1,377,516 B, `_CodeSignature/CodeResources` 2,467 B, `g11p/{functions,pipelines.desc,pipelines.g11p}`).
  - All 5 `24B156`-shipped bundles (`DepthProcessorV1`, `MattingV2`, `MetalFilter`, `SDOFRenderingV3`, `VideoStabilizationV2`) retain `24B156` top-level files plus `g11p/`.
  - `/System/Library/Video/Plug-Ins/{AppleVideoEncoder.bundle, AppleMCTF.bundle}` both deployed (`Dec 19 19:36`). `/System/Library/VideoCodecs/` is empty on disk (expected; `ave.videoencoder` is a DSC virtual image).

### Open Findings & Risks
1. **Unverified `l8_dlopen` / `AVEEncoderRegister` / DSC-stub contract (`device/hybrid27fix/l8hybrid27.c:955-1005`):**
   - `l8_dlopen` intercepts `dlopen("/System/Library/VideoCodecs/ave.videoencoder", mode)`, loads `22H390` `AppleVideoEncoder`, calls `H264H9EncoderRegister()` and `H9EncoderRegister()` directly under `g_ave_reg_lock`, and returns the donor handle.
   - **Gap A:** `l8hybrid27.c` does **not** interpose `dlsym` to synthesize `AVEEncoderRegister` (contrary to the Round 6 screen-recording design at `docs/research/2026-12-19-hybrid27-round6-screen-recording.md:156`). Since `22H390` `AppleVideoEncoder` lacks `AVEEncoderRegister`, any caller calling `dlsym(handle, "AVEEncoderRegister")` receives `NULL`. Whether `24B156` `VideoToolbox` requires `AVEEncoderRegister` (or ignores `NULL` once `H264H9EncoderRegister`/`H9EncoderRegister` have run) has **not** been proven on live `videocodecd`.
   - **Gap B:** As Round 6 haptics proved for `IOServiceMatching` (`docs/research/2026-12-19-hybrid27-round6-haptics.md:16-21`), `DYLD_INTERPOSE` cannot intercept direct DSC `__TEXT_STUBS` (`adrp+add+br`) branch islands. Whether `24B156` `VideoToolbox` invokes `dlopen` via a patchable GOT slot or a direct DSC stub is not verified here (`VideoToolbox` was not extracted in `/tmp/dsc24_extract`).
   - **Gap C:** `videocodecd` runs with hardened entitlements / sandbox; live `dlopen` of `/System/Library/Video/Plug-Ins/AppleVideoEncoder.bundle/AppleVideoEncoder` inside `videocodecd` remains unverified (also explicitly marked unverified in `device/hybrid27fix/README.md:103-105`).
2. **`AppleMCTF.bundle` has no `l8_dlopen` redirect or load-path verification:**
   - `22H390` `AppleMCTF.bundle` is staged on disk via `scripts/hybrid_rootfs.py:72-75`, fixing the `AppleAVE2UserClient` `sel=1/4/5` mismatch only if `24B156` loads it from disk rather than a virtual DSC path. Its actual load path and runtime `dlopen` compatibility on `24B156` remain unverified.
3. **`D331p/AVCaptureSession.plist` secondary deltas remain:**
   - Binary plist check (`grep -ac`) confirms `synchronizedStreamsSwitchOverParameters` is present (`1`), while `previewQualityAdjustedPhotoFilterRenderingSupported` (`0`) and `synchronizedStreamsBaseZoomFactorOverrides` (`0`) remain absent (noted in Round 6 as secondary candidates to test only if filters/1x→2x switching still fail unlocked).
4. **Ownership & donor-tracking hygiene defect:**
   - `/System/Library/Video/Plug-Ins/{AppleVideoEncoder.bundle,AppleMCTF.bundle}` and `/System/Library/VideoProcessors/{DisparityV3.bundle,UB.bundle}` (plus their contents) are owned by **`mobile:staff`** instead of `root:wheel`, and none of them (nor `VirtualAudio`) appear in `/usr/lib/.liter8-hybrid27-donor.state` (`182` lines, tracking only `AGXMetalA12.bundle` and `MTLCompiler.framework`). Likely deployed outside the donor-state rollback tracker (or preserving extracted host UID 501). While mode `0755`/`0644` permits reading, `root:wheel` ownership is standard for `/System/Library` bundles and should be enforced at deploy time, and rollback tracking should cover them.
5. **Discriminating unlocked live test needed:** Run `avw_probe`/`camprobe2 vt` (H.264 & HEVC HW encode, checking `UsingHW == 1` and zero `AVE_UC_Open 0xe00002c2`), record 5 s video + audio in `Camera.app`, test 1x→2x tele switch, flash, front/TrueDepth camera, Portrait, and live filters, and verify `AppleMCTF` load path.

---

## 4. Subsystem 2: Audio

**Status:** **WORKS** (deployment, 9-factory patch, daemon health, and idle syslog clean); live audible playback, mic capture, Bluetooth/AirPlay routing, and `VPV7`-vs-`VPV8` VoIP remain **UNVERIFIED**.

### Live Evidence
- **Hardware drivers (`ioreg`):**
  - `AppleCS42L75Audio` (`id 0x1000003b4`, `registered, matched, active`, `DeviceAttached = Yes`).
  - `Codec` (`AppleEmbeddedAudioDevice`, `CS42L75`, `id 0x100000612`, `exclusive access owner = 142`, `clock domain = 1885957684`).
  - `Speaker` (`AppleEmbeddedAudioDevice`, `CS35L27`, `id 0x100000632`, `exclusive access owner = 142`, `supports prewarming = Yes`, `clock domain = 1885957680`).
- **Daemons & HAL plugins:**
  - `audiomxd` PID 142 (`running`, `runs = 1`, `trampolined = 1`, `uses proxy = 1`, `DYLD_INSERT_LIBRARIES=/usr/lib/l8hybrid27.dylib`, `0` crashes).
  - `/Library/Audio/Plug-Ins/HAL/VirtualAudio.plugin` present (patched `VirtualAudio`, `7,973,072` B, `Dec 19 19:36`, SHA-256 `71bab925e0491462cd6a8b29461d6a361385e05befed0cd44ef2fc286473988e`).
  - `/System/Library/Audio/Plug-Ins/HAL/` contains all 10 stock drivers (`AirPlayHalogen`, `AppleAOPAudioPlugin`, `AppleTimeSyncAudioClock`, `BTAudioHALPlugin`, `BasebandVoice`, `BuiltinAudioPlugin`, `CarPlayHalogen`, `NetworkUplinkClock`, `OctaviaHalogen`, `usbaudiodxpc`).
  - `/Library/Audio/Tunings/D331p/{AU (51), Haptics (32), Sidetone (4), VAD (41), VPV7 (117)}` and `/System/Library/PrivateFrameworks/MediaExperience.framework/D331p/` (13 plist entries) deployed.
- **Byte-for-byte live verification of `f8a216b` / `2a56918` semantic `VirtualAudio` patch (`od` read-only on device):**
  - `cave_trampoline @ 0x73e000` (10 words): `71000c1f 54000041 17ef828f 97e4d71b d0000228 b9414908 7100051f 54000041 17ef8289 17ef8297` (Round 5 telemetry-enable trampoline **active**).
  - `cave_prefix @ 0x73e028` (4 words): `97e3641c 2a0003e1 d100e3a0 17f382d6` (dynamic `getProduct()` → `mov w1, w0; sub x0, x29, #0x38; b 0x41eb8c` **active**).
  - `enable_site @ 0x31ea3c`: `14107d71 d503201f` (`b 0x73e000; nop`).
  - `actuator_mask @ 0x394da8`: `d2afe00a f2c801ea ea0a013f` (`mov x10, #0x7f000000` — bits `24, 25` **SET**, restoring `d33_actuator_general.austrip`).
  - `rdb_prefix_site @ 0x41eb84`: `140c7d29 d503201f` (`b 0x73e028; nop`).
  - All 8 jump tables restored for `ProductID = 24, 25`:
    - `ProductHasFeature[24..28]` (`0x560724`): `b8 b8 b8 b8 b8` (`p=24,25 == 26,27,28`).
    - `getDSPGraphMode[24..28]` (`0x11b25c`): `0c 0c 0c 0c 0c` (`p=24,25 == 26,27,28`, mode 1).
    - `SpeakerSettings[24..28]` (`0x1d1d10`): `488 488 7c0 488 488` (`p=24,25 == 27,28`).
    - `PlatformAttr[24..28]` (`0xd3e14`): `328 328 328 328 328` (`p=24,25 == 26,27,28`).
    - `RoutingHandlers[24..28]` (`0x1d09f8`): `b0 b0 b0 b0 b0` (`p=24,25 == 26,27,28`).
    - `RoutingDB[24..28]` (`0x1d0ee8`): `93c 93c 954 93c 99c` (`p=24,25 == 27`).
    - `TransducerDB[24..27]` (`0x1d2010`): `284 284 284 0fc` (`p=24,25 == 26` 4-mic).
    - `DeviceSettingsMic[24..28]` (`0x1d03d4`): `10 10 10 10 10` (`p=24,25 == 26,27,28`).
- **Live `idevicesyslog` (`20,257` lines across `10 s` + `8 s`):**
  - `VirtualAudioDevice_LDCM` started cleanly at `48000.0 Hz`.
  - **`0`** `AggregateDevice_CommonBase.cpp:2657` exceptions.
  - **`0`** `VAD - NULL Output` fallbacks.
  - **`0`** `VirtualAudio_PlugIn.mm:3012` (`nort`) or `:3776` exceptions.
  - **`0`** `AQMEIO_HAL.cpp:1603 Error -1`.
  - Minor/benign lines seen: `MEMixerChannel.cpp:5044 GetParameters unimplemented for param 14` (`2x`), `AQMEIO_HAL.cpp:1610 BT property kBluetoothAudioDeviceUserSelectedDeviceType not found on portID=202` (`1x`), and `UserEventAgent` `kTCCServiceMicrophone` Code=2 (`1x`, non-bundle executable refused by `tccd`).

### Remaining Unverified Gaps
- Active audible Playback (bottom + top speakers), earpiece call routing, `PlayAndRecord` / Voice Memos capture, Camera video audio track (previously 274 x 6-byte silence frames in `IMG_0008.MOV`), Bluetooth/AirPlay/CarPlay routes, and `VPV7` (`D331p`) vs `VPV8` (`24B156` `D431`) `VoiceProcessingIO` (`vpio`). Also note `VirtualAudio` is not tracked in `/usr/lib/.liter8-hybrid27-donor.state`.

---

## 5. Subsystem 3: Haptics

**Status:** **WORKS** (kernel bridge, `VirtualAudio` actuator patch, and `hapticd` activation verified live); physical Taptic Engine vibration **UNVERIFIED**.

### Live Evidence
- **`KernelHybridHapticsResolver` (`7f0fe14`, wired in `KernelPlanResolvers.swift:202`) confirmed LIVE in IORegistry:**
  - `ioreg -r -c AppleHapticsSupportCallan -d 1`: `id 0x10000034b`, `FirmwareVersion = "2.19.0"`, `ControllerVersion = "2.02.08"`, `TCalVersion = 10`, `PSClVersion = 3`, `MatchingCoeffBinFound = Yes`, `DeviceOpenedByEventSystem = Yes`, `TimeStampsMs = {AHSStart=58972, AFUFWReceived=68029, AFUHapticAssetsReceived=68324, HapticAssetsSent=68325, AKCIFound=69171, FirmwareSetUp=69183}`.
  - **`ioreg -r -c AHSFirmwareReadyNotifier -d 1` returns `AHSTemperatureReporter` (`id 0x1000006da`, `registered, matched, active`, `IOUserClientClass = IOHIDEventServiceUserClient`)**, proving `OSMetaClass` superclass insertion worked cleanly on cold boot after AFU firmware delivery.
  - `AppleActuatorSecondaryAudio` (`device UID = "Actuator"`, `exclusive access owner = 142`, `supports prewarming = Yes`) and `AppleAOPAudioButtonHapticDevice` (`id 0x1000005c0`, active `AppleAOPButtonHapticsServiceUserClient`) are healthy.
- **Daemon activation confirmed LIVE:**
  - `launchctl print user/501/com.apple.audiomxd` reports **`"com.apple.audio.hapticd"` → `active = 1`, `managed = 1`** (was `active = 0` in Round 5!).
- **Supporting assets & cleanup:**
  - All 30 files in `/Library/Audio/Tunings/D331p/Haptics/` (including `hapticengineconfig.plist` `24,332` B) deployed; `/System/Library/Frameworks/CoreHaptics.framework/` present.
  - `VirtualAudio` `ActuatorSettingsFactory` bitmask @ `0x394da8` confirmed `0x7f000000` (Section 4).
  - Unreachable `IOServiceMatching` interposer confirmed removed from `device/hybrid27fix/l8hybrid27.c` (`dd06c11`).

### Remaining Unverified Gap
- Physical Taptic Engine actuation (`CHHapticEngine` init/start/pattern without error `4099`, `AudioServicesPlaySystemSound(4095)` without `SSServerImp.cpp:1250 error 560559212`, and UI/keyboard haptics) could not be executed in a read-only audit. Discriminating test: run the Round 6 haptics probe or toggle keyboard haptics/ring switch on device and verify `HapticsVADRoutedToActuator` succeeds with zero `AQMEIO_HAL` errors.

---

## 6. Subsystem 4: GPU, Compositor, Screen Recording & Thumbnails

**Status:** GPU/IOSurface/Compositor kernel stability **WORKS** (overall **DEGRADED** due to P1 `IOMFB` zeroed fields & P2 missing `QuartzCore` `g11p` slice); **`Files` QuickLook preview BROKEN**; `mediaanalysisd` **DEGRADED**; `replayd` & visual Photos thumbnails **UNVERIFIED**.

### Live Evidence
- **GPU & Metal compiler stack:**
  - `AGXAcceleratorG11P_B0` (`id 0x100000351`, `registered, matched, active`): `IOSourceVersion = "328.5"`, `CommandSubmissionEnabled = Yes`, `recoveryCount = 0`, `lastRecoveryTime = 0`, `Device Utilization % = 67` (during audit snapshot).
  - `/System/Library/Extensions/AGXMetalA12.bundle/` contains reconstructed `AGXMetalA12` (`803d032e...`), `ds.g11p` (`6cac1a0e...`), and `.liter8-hybrid27-orig` backups.
  - `/System/Library/PrivateFrameworks/MTLCompiler.framework/Versions/{32023,32024}/` present; **3 `MTLCompilerService` workers** active (PIDs 2676, 2738, 2745; `lhook:l8hybrid27.dylib`).
- **Round 6 `IOSurface` fixes (`d990e9c`, `1631b79`) confirmed effective on live device:**
  - `KernelHybridIOSurfaceSharedResolver` (`map_shared_pair` `mov w5, #0xb8 -> #0xd0`) + `KernelHybridIOSurfaceTransactionResolver` (`trap[10..12]` / `sel[57..59]`) wired in `KernelPlanResolvers.swift:199-200`.
  - **`0` `IOSurfaceQueryTransactionList` faults** across `20,257` lines (`18 s`) of live `idevicesyslog` (down from `580` in `15 s` in Round 5!).
  - **`0` `IOGPUMetalTexture.cold.4` crashes** across the entire `3 h` current boot (`Photos`, `Preferences`, `PosterBoard`, `videocodecd`, `mediaanalysisd` all clean of `.cold.4`).
  - **`0` `backboardd` / `SpringBoard` / `PosterBoard` / `ThumbnailsAgent` / `replayd` crashes** on this boot (PIDs `2723`, `2725`, `2730`, `2734` restarted ~12 min before audit; `ThumbnailsAgent` PID 2211 & `replayd` PID 2734 show only `JETSAM_REASON_MEMORY_LONGIDLE_EXIT`).

### Concrete Bugs & Gaps Found
1. **BROKEN — `Files` QuickLook preview hang (2x `0x8BADF00D` watchdog, non-GPU root cause):**
   - `Files-2026-12-19-221840.ips` (`process-exit` 5.0 s) and `Files-2026-12-19-221927.ips` (`scene-update` 10.0 s) both block on the main thread at:
     `DOCItemCollectionViewController._handlePrimaryAction` → `DOCPreviewController.set(_:defaultIndex:)` → `-[QLPreviewController reloadData]` → `-[QLPreviewController _setCurrentPreviewItemIndex:updatePreview:animated:]` → `URL.bookmarkData` → `FPCreateBookmarkableStringFromDocumentURLWithOptions` → `-[FPXPCAutomaticErrorProxy forwardInvocation:]` → `xpc_connection_send_message_with_reply_sync`.
   - **Root cause:** tapping a file to open QuickLook preview hangs on a synchronous `FileProvider` XPC reply (not a Metal/GPU/`IOSurface` defect; cross-track with `l8filesfix` / `fileproviderd`).
2. **DEGRADED — `mediaanalysisd` OOM abort (`mediaanalysisd-2026-12-19-214944.ips`, `SIGABRT`, exit `-6`):**
   - Crashed in `-[PHAssetResourceRequest _streamDataAtURL:error:dataHandler:]` → `-[NSConcreteMutableData appendBytes:length:]` → `__CFReallocationFailed` (`lastExceptionBacktrace`). Distinct from the fixed `IOGPUMetalTexture.cold.4` bug; caused by buffering an oversized photo/video resource into memory.
3. **P1 Gap — `KernelHybridIOMFBResolver` zeroes `SwapEnd` bytes `[0x352..0x513]` (`Sources/Liter8Core/Resolvers/Kernel/KernelHybridIOMFBResolver.swift:19-25`):**
   - Only `[0x000..0x351]`, flag `0x3f2 -> 0x3f0`, and layer flags `0x52e..0x531 -> 0x50c..0x50f` are copied. Brightness/EDR/ambient-lux/blit fields in `[0x354..0x456]` are zeroed (visual/EDR impact unverified; does not break `swap_submit`).
4. **P2 Gap — `QuartzCore.framework/default.metallib` missing A12 `g11p` slice:**
   - Live `/System/Library/Frameworks/QuartzCore.framework/default.metallib` (`8,682,464` B) and empty `default.pipelinelib/` remain unchanged (AIR JIT fallback works with latency/fault noise).
5. **Unverified visually:** Recents swipe animation flicker, Photos Library (8,858 items) thumbnails, JPEG green-border check (`maxPx`), `Preview.app` image open, and `replayd` Control Center screen recording (blocked on unlocked UI + Section 3 `l8_dlopen` check).

---

## 7. Subsystem 5: Display, Biometrics & Sensors

### 5a. Display, True Tone & Auto-Brightness — **WORKS** *(toggles **UNVERIFIED**)*
- `AppleCLCD` (`id 0x1000002ea`): `NormalModeEnable = Yes`, `NormalModeActive = Yes`, `IOMFBBrightnessCompensationEnable = Yes`, `edrScaleinGP = Yes`, `IOMFBBrightnessLevel = 44`, `ALSSChannelCount = 4`, `ALSSWindowCount = 16`, `ALSSSupported = No` (IOMFB panel flag, unchanged).
- `AppleARMBacklight` (`id 0x100000253`): `backlight-control = Yes`, `CurrentNits = 2` (screen off/dim), `new-backlight-architecture = Yes`.
- `AppleSPUCT721` (`id 0x100000603`, `com.apple.driver.AppleALSColorSensor`): `ALSSensorType = 4`, `UseAABPlugin = Yes`, `manufacturer = "IceFish2"`, `HIDServiceSupport = Yes`.
- `backboardd(CoreBrightness)[2723]` active (`14x` debug `BSI-barrier` lines in `10 s` syslog, `0` errors).
- *Historical boot-race note:* `chronod-2026-12-19-194029.ips` (boot+37 s) aborted once in `+[UIScreen initialize]` → `+[CADisplay displays]` → `ensure_displays()` → `query_displays()` → `abort()` (did not recur after boot settled).
- True Tone & Auto-Brightness visual shifts remain **UNVERIFIED** on locked device.

### 5b. Biometrics / Face ID (`biometrickitd.pearl` / `Pearl`) — **BROKEN** *(expected tethered limitation)*
- `system/com.apple.biometrickitd.pearl`: PID 143, `running`, `runs = 1`, `DYLD_INSERT_LIBRARIES=/usr/lib/l8hybrid27.dylib`, `CoreMotion` watchdog ping active (`2x` in `10 s`), `0` crashes.
- `AppleH10PearlCam` (`id 0x10000062c`) active.
- `ApplePearlSEPDriver` (`id 0x1000006ea`, `registered, matched, active`): **`"PearlSelfTestResult" = 35988` (`0x8c94`)**.
  - Compare prior documented `33940` (`0x8494` = `0x8000` Savage cert | `0x0400` Display check | `0x0080` DCN kernels | `0x0010` Romeo SN | `0x0004` FDR data; `docs/research/2026-12-19-hybrid27-latent-bugs.md:99-101`).
  - Live boot adds bit **`0x0800`** (not decoded in this read-only audit; requires `kc22` `ApplePearlSEPDriver` disassembly if investigating). Expected tethered/unpersonalized SEP/FDR limitation; Face ID unavailable, non-fatal.
- *Adjacent auth crash noted:* `coreauthd-2026-12-19-194109.ips` aborted once in `l8_daemon_credentialOfType` → `-[NSXPCEncoder _checkObject:]` (from `l8localauth`, unrelated to Pearl hardware).

### 5c. Accelerometer, Gyro, Magnetometer, Proximity & `DevMotion` — **WORKS** *(physical readout **UNVERIFIED**)*
- `AppleSPU`: `15` registered/matched/active nodes.
- `AppleProxHIDEventDriver` (`id 0x1000005d5`, `Transport = SPU`, `Placement = 1`, `DeviceUsagePage = 65280`, `DeviceUsage = 8`, `HIDServiceSupport = Yes`).
- `AppleSPUHIDDriver` active across vendor/sensor usage pairs: `65292/1,3,4,5,7,8,21,22` (incl. `devmotion` `65292/4`, `devmotion6` `65292/5`, `devmotion10` `65292/8`), `32/49`, `65280/3,9,10,255`, plus `AppleSPUCT721` (`65280/4`), `AppleSPUSmartCoverDriver` (`65280/41`), `AOPTouchHIDDriver` (`13/1`), and `IOHIDEventDriver` (`32/138`).
- `KernelHybridDevMotionResolver` (`43` records, `KernelPlanResolvers.swift:204`) is wired into `boot-hybrid-sep`. Live `18 s` syslog shows **`0` `Bad device motion report` faults** (down from `451x` in prior logs), and `CoreMotion` watchdog pings are firing in both `cameracaptured` and `biometrickitd`.
- Physical sensor streaming (compass heading, rotation, proximity blanking during calls) remains **UNVERIFIED** on idle device.

### 5d. Battery & Thermal (`BatteryPack`, `VirtualTemperature`, `thermalmonitord`) — **DEGRADED** *(P2 `bank[0]` error)*
- Daemons: `powerd` PID 51 (`runs = 1`), `thermalmonitord` PID 68 (`runs = 1`), `dasd` PID 88 (`runs = 1`), all healthy. `Thermal Level: 0`, `Thermal State: nominal` across recent crash logs.
- Hardware sensors & platform plists: `27` `AppleARMPMUTempSensor` nodes, `AppleEmbeddedNVMeTemperatureSensor` (`NAND CH0 temp`), `AppleARMPMUPowerSensor` (`PMU VP0u`), `ApplePMPEvent` (`Battery` usages 1–3), `/System/Library/ThermalMonitor/D331pAP-Info.plist` (`36,181` B), `/System/Library/PPM/BatteryModels/D331p/{1839,1908,1924,2168}.rcmodel`, `/System/Library/EventTimingProfiles/D331p.{Default,Touch}.plist`, `/usr/share/kpep/a12.plist`.
- **`KernelHybridBatteryPackResolver` (`7f0fe14`) confirmed LIVE:**
  - `ioreg -r -c AppleSmartBatteryPack -d 1` matches `AppleSmartBattery` (`id 0x100000506`) with `"ID" = 0`, `"Temperature" = 3169` (`31.69 °C`), `"VirtualTemperature" = 3159` (`31.59 °C`), and `"BatteryData"["VirtualTemperature"] = 3150` (`31.50 °C`).
  - `AppleBatteryAuth` (`id 0x10000050e`): `"PackIndex" = 0`, `"TrustedBatteryEnabled" = No` (deliberately unmodified per `KernelHybridBatteryPackResolver.swift:62-63`).
  - `dasd`'s `50x/15 s` `VirtualTemperature unavailable across all AppleSmartBatteryPack nodes` error is **completely gone** (`0` hits in `18 s` live syslog).
- **Still open (P2):** live `8 s` `idevicesyslog` caught **`1x` `[Error] powerd(): _readPackAndBankBatteryData: bank[0] not found in IORegistry (bankCount=1)`**. Requires disassembling `24B156` `powerd`'s `_readPackAndBankBatteryData` to identify the exact missing bank/key schema (do not weaken guards or spoof trust flags).

---

## 8. Other Current-Boot Crashes Seen (Out-of-Scope Context)

Logged for completeness so media/HW issues are not conflated with unrelated crashes:
- `Preferences-2026-12-19-194406.ips`, `Preferences-2026-12-19-195220.ips` (`0x8BADF00D` watchdog on `process-exit`).
- `Preferences-2026-12-19-195402.ips` (`EXC_BAD_ACCESS` / `CODESIGNING Invalid Page` at corrupt PC inside `-[UIView _removeGeometryChangeObserver:]` → `-[NSConcreteMapTable setObject:forKey:]`).
- `GSSCred-*.ips` (recurring ~every 20 min, `SIGTRAP`), `Patcher-*.ips` (missing `@loader_path/.jbroot/usr/lib/libroothide.dylib`), `Sileo-2026-12-19-211156.ips` (`RUNNINGBOARD` kill).

---

## 9. Prioritized Action Items (Next Steps)

1. **[P0 / Verify] Live unlocked Camera + `videocodecd` + `replayd` test:** Verify `l8_dlopen` actually intercepts `VideoToolbox`'s `dlopen("/System/Library/VideoCodecs/ave.videoencoder", ...)` (check GOT vs DSC `__TEXT_STUBS` in `24B156` `VideoToolbox`), check whether `dlsym(h, "AVEEncoderRegister") == NULL` breaks `VideoToolbox`, verify `AppleMCTF.bundle`'s `24B156` load path, and run unlocked `avw_probe` + Camera video recording + 1x→2x lens switch + Portrait/filters + Control Center screen recording.
2. **[P0 / Triage] `Files` QuickLook preview `0x8BADF00D` hang:** Trace the `fileproviderd` peer blocking `FPCreateBookmarkableStringFromDocumentURLWithOptions` when `DOCPreviewController` calls `URL.bookmarkData`.
3. **[P1 / Verify] Live unlocked Audio, Haptics, & Compositor acceptance:** Play audible bottom/top speaker + earpiece audio, record Voice Memos + Camera video audio, test BT/AirPlay & `VPV7` VoIP call audio, trigger `CHHapticEngine` + `4095` vibrate physically, visually confirm no Recents flicker, no green JPEG padding, and working Photos Library thumbnails & `Preview.app`.
4. **[P1 / Code Hygiene] Staged bundle ownership & rollback tracking:** Ensure `AppleVideoEncoder.bundle`, `AppleMCTF.bundle`, `DisparityV3.bundle`, `UB.bundle`, and `VirtualAudio` deploy as `root:wheel` and are tracked in `.liter8-hybrid27-donor.state` (or equivalent manifest rollback).
5. **[P2 / Follow-up] Residual parity gaps:** `powerd` `_readPackAndBankBatteryData: bank[0] not found`, `KernelHybridIOMFBResolver` zeroed `SwapEnd` `[0x352..0x513]` fields, `QuartzCore/default.metallib` missing `g11p` slice, `D331p/AVCaptureSession.plist` omitted `previewQualityAdjustedPhotoFilterRenderingSupported` / `synchronizedStreamsBaseZoomFactorOverrides`, `mediaanalysisd` `PHAssetResourceRequest` OOM, and decoding `PearlSelfTestResult` bit `0x0800`.
