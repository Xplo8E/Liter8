# Hybrid iOS 27.2.1 (`24B156`) on `22H390` A12 (`iPhone11,6` / `d331pap`) — Round 5 Track 2: Audio & Haptics

Date: 2026-12-19  
Scope: Track 2 (`audio-haptics`) root-cause engineering and semantic compatibility fixes.  
Non-goals: Non-hybrid `boot-sep` (`274` records on `22H390`) is untouched. No kernelcache resolver was added or modified (both confirmed root causes are cleanly resolved in userland). Ramdisk/boot artifacts were not rebuilt and the device was not rebooted or erased.

## 1. Executive Summary

| Symptom | Confirmed Root Cause | Fix Implemented | Verification Level |
| --- | --- | --- | --- |
| Audio produces no sound even with 250 `D331p` audio assets deployed | **`24B156` `VirtualAudio` self-contradiction on Speaker telemetry stream usage.** `AggregateDevice_CommonBase.cpp:2655` (`0x138a34..0x138ae0`) requires the Speaker telemetry input stream to be ON when `mode == 3 \|\| g_speaker_has_telemetry_stream == 1`, whereas the telemetry-enable helper (`0x31ea3c`) only checks `mode == 3`. On `24B156` product enums `{87,88,96,97,100,101}` (`mode=1`) and `{104,105}` (`mode=2`), `g_speaker_has_telemetry_stream` (`0x784148`) is `1`, so `mStreamIsOn` stays `0`, throwing `std::runtime_error: "Speaker is in device topology, but telemetry stream usage is off"` and falling back to `"VAD - NULL Output"`. | Added semantic, fail-closed patcher [`scripts/hybrid_virtualaudio_fix.py`](../../scripts/hybrid_virtualaudio_fix.py) + tests [`Tests/test_hybrid_virtualaudio_fix.py`](../../Tests/test_hybrid_virtualaudio_fix.py). Inserts a 10-word trampoline into zero-filled `__TEXT` tail padding (`0x73e000`) so `0x31ea3c` mirrors `0x138a34..0x138ae0` (`mode == 3 \|\| g_speaker_has_telemetry_stream == 1`) without altering `ProductID`, DSP tunings, or the assertion. | Exact `24B156` binary patch + `r2` disassembly + `ldid`/`codesign -v` + unit/negative/idempotency tests passing; **hardware unverified** until staged into `donor-overlay/` and deployed. |
| Vibration/haptics do not trigger even with `hapticengineconfig.plist` deployed | **Missing `AHSFirmwareReadyNotifier` IOService class on `22H390`.** `24B156` `AudioToolbox` (`HapticServerManager::Initialize`) gates `AVHapticServer` / `com.apple.audio.hapticd` startup on `IOServiceMatching("AHSFirmwareReadyNotifier")`, using it strictly as a presence signal (`IOObjectRelease` + `setFWReady(true)`). `22H390` `AppleHapticsSupportCallan` (`AppleHapticsSupport-9.21`) lacks `AHSFirmwareReadyNotifier` (introduced in `AppleHapticsSupportLEAP` / `11.6`), so `com.apple.audio.hapticd` remains `active = 0` and all CoreHaptics clients time out with error `4099`. | Extended marker-gated pure-C [`device/hybrid27fix/l8hybrid27.c`](../../device/hybrid27fix/l8hybrid27.c) with a 5th `__DATA,__interpose` entry (`IOServiceMatching`). When the hybrid marker is active and `"AHSFirmwareReadyNotifier"` is absent while `"AppleHapticsSupportCallan"` is live, returns `IOServiceMatching("AppleHapticsSupportCallan")`; preserves stock behavior when marker is absent, on any other class, or when real `AHSFirmwareReadyNotifier` exists. | Host self-tests + dynamic jbroot tests + full `arm64+arm64e` `iPhoneOS27.0.sdk` build/signature/`0x50` interpose check passing (`Tests/l8hybrid27-tests.py`); **hardware unverified** until rebuilt `l8hybrid27.dylib` is deployed to `/usr/lib/l8hybrid27.dylib` and `audiomxd` restarts. |

**Cross-track dependency note (from board `#13`/`#14`, `camera-isp`):** `24B156` `libMobileGestalt.dylib` routes `HWModelDescriptionForAudio` (and the other 5 `HWModelDescriptionFor*` keys) through `IODeviceTree:/product/unique-model`, which is missing on `22H390` `d331pap`. Track `camera-isp` is supplying `unique-model` via `devicetree-normal-hybrid-sep`. `VirtualAudio` itself does **not** reference `HWModelDescriptionForAudio` or `unique-model`.

---

## 2. Live Device Evidence (`iPhone11,6` / `d331pap`, 964-record `boot-hybrid-sep`)

Hardware drivers and audio assets are healthy in `ioreg`:
- `AppleCS35L27Amp` (`id 0x1000003cf`): `"DeviceAttached" = Yes`, `"AmpImonCalibrationSuccess" = Yes`.
- `Speaker` (`AppleEmbeddedAudioDevice`, `id 0x100000640`): `"clock domain" = 1885957680`, 1 input telemetry stream (`stream ID = 100`, 4 ch V/I), selector control `369` (`'dsrc'`: `'spV0'`, `'spI0'`, `'spV1'`, `'spI1'`).
- `Actuator` (`AppleActuatorSecondaryAudio`, `"clock domain" = 1885957685`, userclient held by `audiomxd[149]`).
- `AppleHapticsSupportCallan`: `"FirmwareVersion" = "2.19.0"`, `"ControllerVersion" = "2.02.08"`, `"MatchingCoeffBinFound" = Yes`, `"DeviceOpenedByEventSystem" = Yes`, `TimeStampsMs.FirmwareSetUp = 87915`.
- `AHSFirmwareReadyNotifier`: **absent** in live `ioreg`.
- `launchctl print user/501/com.apple.audiomxd`: `"com.apple.audio.hapticd"` has **`active = 0`** (while `SystemSoundServer-iOS`, `AURemoteIOServer`, `AudioSession`, `AudioUnitServer`, `AudioQueueServer`, `AudioFileServer`, `AudioComponentRegistrar`, `AudioComponentPrefs`, `driver-registrar`, `adam.xpc`, `voicetrigger.xpc`, and `audiomxd.watchdog` are all `active = 1`).
- `IOPlatformExpertDevice`: `"target-type" = <"D331p">`, `"compatible" = <"D331pAP","iPhone11,6","AppleARM">`, `"model" = <"iPhone11,6">`. (Serials/UUIDs/MLB values omitted.)

### 2.1 Audio Probe Syslog Excerpts (`r5_syslog_run.txt`, 94,197 lines)

All three speaker routes fail with the exact same `VirtualAudio` exception and fall back to `"VAD - NULL Output"`:

- **`PlayAndRecord` (`AggDev 10`, lines 14757–14969 / 16925–17146):**
  ```
  14757: audiomxd(VirtualAudio)[149] <Debug>: AggregateDevice_Common.cpp:122   Built StreamUsageMask for input: { 1, 0, 0 }.
  14761: audiomxd(VirtualAudio)[149] <Debug>: AggregateDevice_Common.cpp:122   Built StreamUsageMask for output: { 0, 1 }.
  14768: audiomxd(VirtualAudio)[149] <Notice>: AggregateDevice_Common.cpp:263  Setting VA input stream usage to mNumberStreams: 3; mStreamIsOn: [100], output stream usage to mNumberStreams: 2; mStreamIsOn: [01]
  14968: audiomxd(VirtualAudio)[149] <Notice>: AggregateDevice_CommonBase.cpp:2655  Speaker telemetry is at index 1, input stream usage mask is 0
  14969: audiomxd(VirtualAudio)[149] <Error>: AggregateDevice_CommonBase.cpp:2657  EXCEPTION (std::runtime_error) [inStreamUsage->mStreamIsOn[telemetryStreamIndexInAggregate] == 0 is true]: "Speaker is in device topology, but telemetry stream usage is off"
  17124: audiomxd(VirtualAudio)[149] <Error>: RoutingManager.cpp:3687  Routing is not supported: attempt to activate the routes failed.
  17464: Chain Name:VAD - NULL Output
  ```
- **`Playback` (`AggDev 12`, lines 21093–21294):**
  ```
  21093: audiomxd(VirtualAudio)[149] <Debug>: AggregateDevice_Common.cpp:122   Built StreamUsageMask for input: { 0, 0 }.
  21098: audiomxd(VirtualAudio)[149] <Notice>: AggregateDevice_Common.cpp:263  Setting VA input stream usage to mNumberStreams: 2; mStreamIsOn: [00], output stream usage to mNumberStreams: 1; mStreamIsOn: [1]
  21152: audiomxd(VirtualAudio)[149] <Notice>: AggregateDevice_CommonBase.cpp:2655  Speaker telemetry is at index 0, input stream usage mask is 0
  21153: audiomxd(VirtualAudio)[149] <Error>: AggregateDevice_CommonBase.cpp:2657  EXCEPTION (std::runtime_error) [inStreamUsage->mStreamIsOn[telemetryStreamIndexInAggregate] == 0 is true]: "Speaker is in device topology, but telemetry stream usage is off"
  21264: audiomxd(VirtualAudio)[149] <Debug>: DSPChain.mm:987   Creating DSP chain "VAD - NULL Output"
  ```
- **`SystemSoundsAndHaptics` (`AggDev 14`, lines 68739–68851):**
  ```
  68739: audiomxd(VirtualAudio)[149] <Error>: AggregateDevice_CommonBase.cpp:2657  EXCEPTION (std::runtime_error) [inStreamUsage->mStreamIsOn[telemetryStreamIndexInAggregate] == 0 is true]: "Speaker is in device topology, but telemetry stream usage is off"
  68851: audiomxd(VirtualAudio)[149] <Debug>: DSPChain.mm:987   Creating DSP chain "VAD - NULL Output"
  ```
- **Actuator route is up (line 21460), confirming `setVADRouted(true)` passes:**
  ```
  21460: audiomxd(VirtualAudio)[149] <Notice>: VirtualAudio_PlugIn.mm:8195  - VirtualAudio_Port: [ id: 144; ... core port: [ type: pact; uid: Actuator; ... conn: 1; rout: 1; quies: 0 ] ]
  ```
- **CoreHaptics / `hapticd` XPC timeouts (lines 29945–68438):**
  ```
  29945: audiomxd(CoreHaptics)[149] <Error>: AVHapticClient.mm:1190  -[AVHapticClient setupConnectionWithOptions:error:]: [xpc] Got error during transaction: Error Domain=NSCocoaErrorDomain Code=4099
  32177: r5_audio_probe(CoreHaptics)[2996] <Error>: AVHapticClient.mm:1190  -[AVHapticClient setupConnectionWithOptions:error:]: [xpc] Got error during transaction: Error Domain=NSCocoaErrorDomain Code=4099
  66467: audiomxd(AudioToolbox)[149] <Error>: SSSHapticsPlayer.mm:212   Cannot create parser CHHapticEngine. Error: Error Domain=com.apple.CoreHaptics Code=4099 "(null)"
  ```

`aufx/ldnm/appl` and `aufx/cdly/appl` both resolve cleanly live (not missing AudioUnits). `Device_HAL_Common.mm:1011` (`"Driver does not report correct clock domain for the product, setting clock domain to 0"`) occurs against a `clock-domain` table that is byte-identical between `22H390` and `24B156`.

---

## 3. Binary Root-Cause Analysis

### 3.1 Audio: `24B156` `VirtualAudio` vs. `22H390` `VirtualAudio`

Standalone Mach-O plugin (NOT in DSC): `/Library/Audio/Plug-Ins/HAL/VirtualAudio.plugin/VirtualAudio` (thin `arm64e`, ad-hoc signed, `Identifier=com.apple.audio.CoreAudio.VirtualAudio`, zero entitlements; `__TEXT` has 12,264 trailing zero bytes in `[0x73d018..0x740000)` after `__eh_frame`, `initprot=0x5`).

- **`22H390` (`va22`):**
  - `0x21f6a0()` returned `1` for `{80, 81, 104, 105}` (explicit bitmask `0x0300_0003` at `0x21f6f8..0x21f710`, bypassing the 47-entry blacklist at `0x49e610` which includes `{87, 88, 96, 97, 100, 101, 104, 105}` and excludes `{106, 107}`).
  - Both the telemetry-enable helper (`0x208350..0x208364`) and the assertion (`0xc3674..0xc371c`) checked `0x21f6a0()` (with `0xc371c` falling back to `g_speaker_has_telemetry_stream` at `0x66e3f0`).
- **`24B156` (`va24`):**
  - Replaced `0x21f6a0()` with 4-state `0x11b040(productEnum)` (jump table `0x11b1fc` for `p <= 105`):
    - `m = 1`: `{..., 87, 88, 96, 97, 100, 101}`
    - `m = 2`: `{..., 80, 81, 99, 103, 104, 105}`
    - `m = 3`: `{..., 90, 91, 94, 95, 98, 102, 106, 107, ...}` (default for `p > 105` up to `0xb0` is `3`)
  - `0x45ac4()` returns `(m & ~1) == 2` (`m in {2, 3}`), preserving legacy behavior for `{104, 105}` there.
  - `SpeakerSettingsFactory` (`0x461d50` → `0x46207c` → `0x4628d8` and `0x462100` → `0x462bac`) sets `g_speaker_has_telemetry_stream` (`0x784148`) = **`1`** for `p in {87, 88, 96, 97, 100, 101, 104, 105, 106, 107}`.
  - **Self-contradiction:**
    - `0x138a2c..0x138ae0` (`AggregateDevice_CommonBase.cpp:2655`): requires telemetry ON when `m == 3`, else calls `0x73c78` (once-guarded `SpeakerSettingsFactory` init) and requires telemetry ON when `*(uint32_t *)0x784148 == 1`.
    - `0x31ea34..0x31ea50` (called at `0x106de4`, `0x107628`, `0x107928`, `0x107fc4`, `0x4f05c4`, feeding `0x14c08c w3`): **only** checks `cmp w0, #3; b.ne 0x31ea80`, omitting the `0x784148 == 1` fallback.
  - Product enums with `0x784148 == 1 && m != 3`: `{87, 88, 96, 97, 100, 101}` (`m=1`) and `{104, 105}` (`m=2`). (Product enum `106, 107` return `m=3`, no contradiction.)
  - Globally spoofing `ProductIDOverride` (`com.apple.audio.virtualaudio`) was rejected because it alters DSP tuning, mic, and AEC selection across all of `VirtualAudio`.

### 3.2 Haptics: `24B156` `AudioToolbox` vs. `22H390` `AppleHapticsSupportCallan`

- `com.apple.audio.hapticd` is hosted inside `/usr/libexec/audiomxd`. `audiomxd` is **not** in `device/launchdhook/lhook.c`'s `kHardDeny`, `kSetuidDeny`, or `kDefaultDeny`, so `l8hybrid27.dylib` loads into `audiomxd` whenever the hybrid marker is active.
- In `24B156` `AudioToolbox`:
  - `HapticServerManager::Initialize()` (`0x1b28a7184..0x1b28a724c`) gates `AVHapticServer` creation (`HapticServerDependencyReadinessObserver::checkAndExecuteInternal`, `0x1b2815794`) on `setVADRouted(true)` (passes live, syslog line 21460) and `setFWReady(true)`.
  - `AHSFirmwareReadyNotifier` appears at **only two sites** in the entire `24B156` DSC (`AudioToolbox` `0x1b28a718c` and `0x1b28a721c`):
    1. `IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching("AHSFirmwareReadyNotifier"))` → immediately calls `IOObjectRelease()` (`0x1b813f760`) and sets `w22 = 1`.
    2. `IOServiceAddMatchingNotification(..., "IOServiceFirstMatch", IOServiceMatching("AHSFirmwareReadyNotifier"), cb, ctx, &iter)` → callback `0x1b281548c` iterates `IOIteratorNext`, immediately calls `IOObjectRelease()` (`0x1b813cad0`), and calls `setFWReady(true)`.
  - Neither site reads any property or opens any userclient on the `AHSFirmwareReadyNotifier` object.
  - `AHSPowerInterface` (`0x1b28c228c`) fails non-fatally to `0x1b28c2974` (`"Failed to init AppleHapticsSupportPowerInterfaceResource"`).
  - `CPMSPowerManagerAsync::initializeCPMSForHaptics` (`0x1b27ba1a8`) matches `"AppleHapticsSupport"`, which `AppleHapticsSupportCallan` subclasses.
- Kernelcache comparison:
  - `24B156` `com.apple.driver.AppleHapticsSupportLEAP` (`AppleHapticsSupport-11.6`) publishes `PEtlAHSFirmwareReadyNotifier` and `AHSPowerInterface`.
  - `22H390` `com.apple.driver.AppleHapticsSupportCallan` (`AppleHapticsSupport-9.21`) publishes `AppleHapticsSupportCallan` and `AppleHapticsSupportUserClient`, with **no** `AHSFirmwareReadyNotifier` and **no** `AHSPowerInterface`.

---

## 4. Fixes Implemented

### 4.1 Audio (`scripts/hybrid_virtualaudio_fix.py` + `Tests/test_hybrid_virtualaudio_fix.py`)

- Thin ARM64 Mach-O semantic patcher (`audit` and `patch` subcommands; zero hardcoded offsets, atomic temp+fsync+replace, fail-closed on symlinks, fat binaries, missing/duplicate anchors, partial/tampered caves, or out-of-range branches).
- Discovers `ASSERT_CSTRING` in `__TEXT,__cstring` → unique `ADRP+ADD` xref (`0x138c54`) → backward scan for unique `bl getProduct; bl getTelemetryMode; cmp w0, #3; b.eq` (`0x138a34`) and `bl initSpeakerSettings; adrp x8; ldr w8, [x8, #off]; cmp w8, #1; cset w8, eq` (`0x138ad0..0x138ae0`) → unique telemetry-enable site (`0x31ea3c`, verified via `(x19 & 0xffffffff) & ~2 == 1` and `cbz w21; and w8, w22, w23; tbnz w8, #0, enable`).
- Writes a 10-word (`40` B) trampoline into zero-filled page-aligned `__TEXT` tail padding (`0x73e000` on `24B156`, strictly outside `__eh_frame` `[0x73c8e8..0x73d018)` and inside `initprot=0x5` `__TEXT`):
  ```asm
  0x31ea3c: b    0x73e000
  0x31ea40: nop

  0x73e000: cmp  w0, #3
  0x73e004: b.ne 0x73e00c
  0x73e008: b    0x31ea44       ; enable_target (uses ±128 MiB `b`, not ±1 MiB `b.eq`)
  0x73e00c: bl   0x73c78        ; once-guarded SpeakerSettingsFactory init (preserves x19..x28)
  0x73e010: adrp x8, 0x784000
  0x73e014: ldr  w8, [x8, #0x148]
  0x73e018: cmp  w8, #1
  0x73e01c: b.ne 0x73e024
  0x73e020: b    0x31ea44       ; enable_target
  0x73e024: b    0x31ea80       ; fallback_target
  ```
- Re-resolves from the patched bytes before publishing (guaranteed idempotency), then re-signs ad-hoc with `ldid -S -Icom.apple.audio.CoreAudio.VirtualAudio -Cadhoc`, checking zero entitlements and `codesign -v`.
- Note on signing metadata: `ldid` does not bind `Info.plist`/`Sealed Resources` (`Info.plist=not bound`, `Sealed Resources=none`); `flags=0x2(adhoc)`, `Identifier=com.apple.audio.CoreAudio.VirtualAudio`, and `codesign -v` all pass. Check `audiomxd` plugin load on hardware during re-test.
- `scripts/hybrid_rootfs.py` was left unmodified to avoid cross-track merge conflicts. To stage the patched `VirtualAudio` into a bundle's `donor-overlay/` (which `device/sshrd_hybrid_transplant.sh` validates and deploys automatically with SHA-256 + backup + readback):
  ```sh
  python3 scripts/hybrid_virtualaudio_fix.py patch \
      --input <24B156-rootfs>/Library/Audio/Plug-Ins/HAL/VirtualAudio.plugin/VirtualAudio \
      --output <bundle-dir>/donor-overlay/Library/Audio/Plug-Ins/HAL/VirtualAudio.plugin/VirtualAudio
  ```
  and record its `{relativePath, size, sha256, mode: "0755", category: "virtualaudio_compat"}` entry in `hybrid-overlay-manifest.json` (`donorFiles`, `donorFileCount`, `donorTotalBytes`) — or wire an opt-in `--patch-virtualaudio` flag into `prepare_hybrid_bundle()` during coordinator integration.

### 4.2 Haptics (`device/hybrid27fix/l8hybrid27.c`, `build.sh`, `README.md`, `Tests/l8hybrid27-tests.py`)

- Added 5th pure-C `__DATA,__interpose` entry `IOServiceMatching` (`interpose` section size `0x40` → `0x50` bytes in `build.sh`). No `CoreFoundation`/`Foundation`/`ObjC` linkage added.
- Exact behavior of `l8_IOServiceMatching(const char *name)`:
  - Fast pass-through on reentrancy, `NULL`, any class other than `"AHSFirmwareReadyNotifier"`, or inactive marker.
  - When marker is active, probes `"AHSFirmwareReadyNotifier"` via `IOServiceGetMatchingService(MACH_PORT_NULL, probe)` (which consumes the probe dict reference). If present, releases the service and returns stock `IOServiceMatching(name)` (preserving real `LEAP` kernels).
  - Returns `NULL` safely on probe OOM without calling `IOServiceGetMatchingService(0, NULL)`.
  - Only when `"AHSFirmwareReadyNotifier"` is absent and `"AppleHapticsSupportCallan"` is live, releases the Callan probe handle and returns stock `IOServiceMatching("AppleHapticsSupportCallan")`.
  - If neither is present, returns stock `IOServiceMatching(name)`.

---

## 5. Verification Results (Direct Exit Codes)

- `python3 Tests/l8hybrid27-tests.py` → **`L8HYBRID27_TESTS_RC=0`**, **4/4 passed** (1.008 s):
  - `test_01_build_sh_host_test_only_passes` (includes all 7 new `IOServiceMatching` checks)
  - `test_02_source_invariants`
  - `test_03_ios_sdk_build_and_signature` (universal `arm64+arm64e` built against `iPhoneOS27.0.sdk`, `0x50` bytes `__interpose`, no `CoreFoundation`/`Foundation`/`UIKit`/`libobjc`, zero entitlements, ad-hoc signed, `codesign -v` ok)
  - `test_04_dynamic_jbroot_discovery`
- `python3 -m unittest -v Tests/test_hybrid_virtualaudio_fix.py` → **`VIRTUALAUDIO_TESTS_RC=0`**, **4/4 passed** (2.037 s):
  - `test_synthetic_audit_patch_and_idempotency`
  - `test_negative_guards_fail_closed` (missing/duplicate assertion, duplicate site, non-zero padding, tampered site/cave, symlink, fat Mach-O)
  - `test_exact_24B156_virtualaudio_patch_and_sign` (prior SHA-256 `d4383b94...8e729`, patched SHA-256 `c07ad28d...82f0`, `caveVm=0x73e000`, `Identifier=com.apple.audio.CoreAudio.VirtualAudio`, idempotent re-run)
  - `test_exact_22H390_virtualaudio_fails_closed`
- `python3 scripts/hybrid_virtualaudio_fix.py patch` + `xcrun llvm-objdump` + `r2 -q -a arm -b 64 -m 0x73e000 -c "pd 10"` + `codesign -v` → **`VA_CLI_PATCH_RC=0`**, **`VA_CODESIGN_V_RC=0`**.
- `python3 -m unittest -v Tests/test_hybrid_board_assets.py Tests/hybrid-rootfs-tests.py` → **`REGRESSION_PY_RC=0`**, **39/39 passed** (0.730 s).

---

## 6. Hardware-Unverified Items & Discriminating Re-Test Plan

1. **Audio playback/recording/system sounds after deploying patched `VirtualAudio` (plus `unique-model` DT fix from `#13`/`#14`):**
   - Watch `idevicesyslog` for disappearance of `AggregateDevice_CommonBase.cpp:2657` (`"Speaker is in device topology, but telemetry stream usage is off"`) and `"VAD - NULL Output"`.
   - Check whether `VirtualAudio` hits a follow-on issue loading `22H390` `D331p` tunings (no `.dspg` per-mode files; `VPV7` vs `VPV8`, noted in Round 4 report §2.3) or plugin signature binding (`Info.plist=not bound` under `ldid`).
   - Also check whether `Playback` / `PlayAndRecord` emit audible sound from `Speaker` and whether `Device_HAL_Common.mm:1011` (`clock domain to 0`) affects sample-rate/sync.
2. **Haptics after rebuilding and deploying `l8hybrid27.dylib` to `/usr/lib/l8hybrid27.dylib`:**
   - Restart `audiomxd` (or reboot) and verify `launchctl print user/501/com.apple.audiomxd` reports `"com.apple.audio.hapticd"` with **`active = 1`** (and no `4099` errors in `idevicesyslog`).
   - Watch specifically for:
     - Early-boot timing if `AppleHapticsSupportCallan` publishes before `FirmwareSetUp` completes (currently `FirmwareSetUp = 87915` ms; safe on steady-state restart, verify on cold boot).
     - `AppleHapticsSupportUserClient` wire-protocol compatibility between `24B156` `AudioToolbox` and `22H390` `AppleHapticsSupportCallan` (`9.21` vs `11.6`) once `AVHapticServer` opens it (unable to extract `LEAP`'s `IOExternalMethodDispatch` table definitively in this pass).
     - Non-fatal `AHSPowerInterface` log (`Failed to init AppleHapticsSupportPowerInterfaceResource`) and whether `hapticd` degrades gracefully without it.
3. **Not changed:** No `22H390` non-hybrid `boot-sep` artifact or kernel resolver was modified; `boot-sep` remains `274` records.
