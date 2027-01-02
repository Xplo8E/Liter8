# Hybrid iOS 27.2.1 (`24B156`) on `22H390` A12 (`iPhone11,6` / `d331pap`) — Round 6: Haptics & Motor Vibration

Date: 2026-12-19  
Role: `haptics-vib` (Phase 1 Read-Only Live + Binary Research & Architectural Design)  
Booted image under test: Round 5 `1,339`-record `boot-hybrid-sep` + `normal-hybrid-sep` (`24B156` userland on `22H390` `d331pap` kernel/SEP, RootHide mode).  
Scope & safety: Read-only device diagnostics only; all temporary diagnostic binaries unlinked and verified absent; read-only DMG mounts detached; zero shared source files edited; all device serials, hardware IDs, tokens, and credentials omitted.

---

## 1. Executive Summary

Haptic feedback (`CoreHaptics` / `CHHapticEngine`) and legacy motor vibration (`AudioServicesPlaySystemSound(kSystemSoundID_Vibrate = 4095)`) are both non-functional on the Round 5 deployment **even though** `/usr/lib/l8hybrid27.dylib` (SHA-256 `7e7b8cbf...f444`, carrying the Round 5 `l8_IOServiceMatching` interposer) and `/usr/lib/.liter8-hybrid27-pid1` are deployed on disk.

Live device instrumentation and `24B156` DSC / `22H390` kernelcache disassembly prove **two independent, fatal root causes** why the Round 5 userland `DYLD_INTERPOSE(IOServiceMatching)` shim cannot activate `com.apple.audio.hapticd`:

1. **P0 — `DYLD_INTERPOSE(IOServiceMatching)` is structurally unreachable from `24B156` `AudioToolbox` inside the `arm64e` dyld shared cache (live-proven):**
   - `24B156` `AudioToolbox` (`HapticServerManager::Initialize`, `0x1b28a718c` and `0x1b28a721c`) calls `IOServiceMatching` via `bl 0x1b813f8b0` into a read-only `__TEXT_STUBS` direct branch island (`dyld_shared_cache_arm64e.14 +0xf8b0`):
     `adrp x16, 0x18f585000; add x16, x16, #0x420; br x16` → directly to `IOKit` `IOServiceMatching` (`0x18f585420`).
   - There is **no GOT / pointer indirection** in the DSC-to-DSC call path. Because read-only shared-cache `__TEXT_STUBS` pages cannot be rewritten under `PMAP_CS`/PPL, `dyld4` only applies `__DATA,__interpose` to non-cached Mach-O GOTs and `dlsym`.
   - **Live hardware proof (`DYLD_INSERT_LIBRARIES=/usr/lib/l8hybrid27.dylib`):** In the exact same process where `main_binary -> IOServiceMatching("AHSFirmwareReadyNotifier")` and `dlsym(RTLD_DEFAULT, "IOServiceMatching")` returned `IOProviderClass = AppleHapticsSupportCallan`, invoking `AudioToolbox`'s exact DSC stub (`0x1b813f8b0 + slide`, live words `d0eba230 91108210 d61f0200`) bypassed `l8_IOServiceMatching` completely and returned **`IOProviderClass = AHSFirmwareReadyNotifier`**.
   - **Cross-track finding:** The same direct `__TEXT_STUBS` (`adrp+add+br`) pattern applies to `IOMobileFramebuffer::_kern_SwapEnd` (`bl 0x2301199f0` → `IOConnectCallStructMethod`) and `AppleKeyStore::__aks_unlock_bag` (`bl 0x2480e3af0` → `IOConnectCallMethod`), explaining why those paths only work because of their kernel-side resolvers (`KernelHybridIOMFBResolver`, `KernelHybridAKSPassthroughResolver`), not `l8hybrid27.dylib`'s `IOConnectCall*` interposers.

2. **P0 — `xpcproxy` drops `DYLD_INSERT_LIBRARIES=/usr/lib/l8hybrid27.dylib` on early-boot trampolined daemons (live-proven):**
   - `com.apple.audiomxd` (`pid = 143`, started `17:35:22`, `10 s` after `kern.boottime = 17:35:12`) and `com.apple.backboardd` (`pid = 72`, started `17:35:21`) both have `uses proxy = 1` / `trampolined = 1`.
   - At boot, `session_on == 0` while `/usr/lib/.liter8-hybrid27-pid1` is active, so `device/launchdhook/lhook.c:815-820,1056-1058` spawns `/usr/libexec/xpcproxy` with `inj=0 h27=1` — inserting **only** `/usr/lib/l8hybrid27.dylib` and **omitting** `/usr/lib/lhook`.
   - Because `lhook` is not loaded inside `xpcproxy`, `xpcproxy`'s `posix_spawn(..., POSIX_SPAWN_SETEXEC, "/usr/libexec/audiomxd", ..., job_envp)` is **not interposed** and replaces `envp` with the launchd job environment, wiping `DYLD_INSERT_LIBRARIES`. `l8boot` only restarts `lsd`, `iconservicesagent`, and `SpringBoard` — never `audiomxd` or `backboardd`.
   - **Live hardware proof:** `ps eww -p 72 -p 143` shows zero `DYLD_INSERT_LIBRARIES`, and `proc_pidinfo(PROC_PIDREGIONPATHINFO)` proves **zero** `/usr/lib/l8hybrid27.dylib` or `/usr/lib/lhook` mappings in both `backboardd` (`pid 72`, `535` mapped paths) and `audiomxd` (`pid 143`, `21` mapped paths), while restarted `SpringBoard` (`pid 370`) maps both.

3. **Downstream haptics & vibration stack audit (verified compatible across `22H390` ↔ `24B156`):**
   - Both CoreHaptics (`4099` XPC timeout on `com.apple.audio.hapticd`) and legacy `AudioServicesPlaySystemSound(4095)` (`SSServerImp.cpp:1250`, error `560559212` = `0x2169646c` = `'!idl'` via `MediaExperience` `FVSynthEngine_StartVibrationWithPattern` → `libVibeSynthEngine.dylib` `_VibeSynthEnginePlay` → `AudioToolbox` `_HapticServerManager_VibeEnginePlay`) fail for the **exact same reason**: `AVHapticServer` never initializes because `HapticServerManager::Initialize()` blocks forever on `AHSFirmwareReadyNotifier`.
   - `AppleHapticsSupportUserClient::externalMethod` (`vtable[168]`) is **100% ABI-identical** between `22H390` `AppleHapticsSupportCallan` (`9.21`) and `24B156` `AppleHapticsSupportLEAP` (`11.6`): identical 10 selectors (`0..9`), identical `scalarIn`/`structIn`/`scalarOut`/`structOut` constraints on every selector.
   - `AHSPowerInterface` absence on `22H390` is cleanly non-fatal (`AudioToolbox` `0x1b28c2974..0x1b28c2a98` falls back to `VADPowerBudgetServer`); `CPMSPowerManagerAsync` `"CurrentPower1s"` read on `AppleHapticsSupport` (`0x1b27ba1cc..0x1b27ba274`) is nullable/optional.
   - `hapticengineconfig.plist` schema (`22H390` `D331p` vs `24B156` `D431`) is **100% identical** (`Events` array of 5 entries, zero missing top-level or event keys), and `IODeviceTree:/product/unique-model = "D331pAP"` is live for `-[AVHapticServer loadSynthPreset]`'s fallback path `/Library/Audio/Tunings/D331p/Haptics/hapticengineconfig.plist`.

### Proposed Architectural Fix

Bridge `"AHSFirmwareReadyNotifier"` **natively in kernel space** via a new semantic, fail-closed, hybrid-only Swift resolver **`KernelHybridHapticsResolver`** (`kernel-hybrid-haptics`, `35` records in `boot-hybrid-sep`; non-hybrid `boot-sep` untouched), mirroring the proven `KernelHybridBatteryPackResolver` `OSMetaClass` superclass-insertion pattern:

- Hook `AHSTemperatureReporter::gMetaClass`'s unique `__mod_init_func` `BL OSMetaClass::OSMetaClass` inside `com.apple.driver.AppleHapticsSupportCallan` to insert an immortal `0x28`-byte `OSMetaClass("AHSFirmwareReadyNotifier", &IOHIDEventService::gMetaClass, 0xe8)` directly into `AHSTemperatureReporter`'s superclass chain (`AHSTemperatureReporter -> AHSFirmwareReadyNotifier -> IOHIDEventService -> IOService`).
- **Why `AHSTemperatureReporter` (and NOT `AppleHapticsSupportCallan`):**
  - `AppleHapticsSupportCallan::start()` calls `registerService(0)` at `AHSStart` (`227,064` ms), **9.5 seconds before** firmware download/setup completes (`FirmwareSetUp = 236,608` ms).
  - `AHSTemperatureReporter` (`id 0x1000006ac`) is instantiated and registered **only** inside `AppleHapticsSupportCallan::setupFWSpecificHandlingPolicies()` (`0xfffffff008ea6364` → `0xfffffff008ea6550` → `0xfffffff008ea865c`), which runs **only after AFU delivers and validates the Callan firmware** (`AFUFWReceived = 235,856` ms, `0.75 s` before `FirmwareSetUp`, eliminating the 9.5 s early-boot race and never firing if firmware upload fails).
  - Preserves `AHSTemperatureReporter::getClassName() == "AHSTemperatureReporter"` and all existing `AHSTemperatureReporter` / `IOHIDEventService` / `IOService` matches; works across cold boot and daemon restarts with zero userland injection, zero DSC patching, and zero PPL violations.
- Clean up the now-dead `IOServiceMatching` interposer from `device/hybrid27fix/l8hybrid27.c` during coordinated Phase 2 `l8hybrid27.c` updates.

---

## 2. Live Device Diagnostics (`iPhone11,6` / `d331pap`, `1,339`-record boot)

### 2.1 On-Disk Deployment & Process State

- `/usr/lib/l8hybrid27.dylib`: `167,728` B, `0755 root:wheel`, SHA-256 `7e7b8cbfca6b65b7c09d0f05ea207e4cee4edc8574bcf0941daf3c913654f444` (exact match to repo `device/hybrid27fix/l8hybrid27.dylib` built with `l8_IOServiceMatching`).
- `/usr/lib/.liter8-hybrid27-pid1`: `0` B, `0644 root:wheel`, present.
- `<jbroot>/.liter8-hybrid27`: `0` B, `0644 root:wheel`, present (`lhookctl status`: `enabled for this boot`).
- `/Library/Audio/Plug-Ins/HAL/VirtualAudio.plugin/VirtualAudio`: `7,973,072` B, SHA-256 `c07ad28d746c3851a60c61d4adbc2a1803bdbdb6b04e4a3a34c337019e6182f0` (exact match to Round 5 patched `VirtualAudio`).
- `/Library/Audio/Tunings/D331p/Haptics/`: all `30` files deployed including `hapticengineconfig.plist` (`24,332` B) and all `.wav` tap waveforms.
- `launchctl print user/501/com.apple.audiomxd`:
  - `pid = 143`, `runs = 1`, `state = running`, `username = mobile`, `uses proxy = 1`, `trampolined = 1`, `conclave = com.apple.audiomxd.conclave`.
  - `"com.apple.audio.hapticd"`: **`active = 0`** (while `SystemSoundServer-iOS`, `AudioSession`, `AURemoteIOServer`, `AudioQueueServer`, `AudioFileServer`, `AudioComponentRegistrar`, `AudioComponentPrefs`, `driver-registrar`, `adam.xpc`, `voicetrigger.xpc`, `audiomxd.watchdog` are all `active = 1`).

*(Note: `$JB/usr/bin/ls` and `$JB/usr/bin/rm` are RootHide-patched and prepend `<jbroot>` to root-volume paths like `/usr/lib/...` and `/private/var/tmp/...`; stock `/bin/ls` and raw `unlink(2)` were used to verify real rootfs state.)*

### 2.2 Hardware Driver & IORegistry Health (`ioreg`)

All `22H390` haptic hardware drivers are active and healthy:
- **`AppleHapticsSupportCallan`** (`id 0x10000034b`, `registered, matched, active`):
  - `"FirmwareVersion" = "2.19.0"`, `"ControllerVersion" = "2.02.08"`, `"TCalVersion" = 10`, `"PSClVersion" = 3`
  - `"MatchingCoeffBinFound" = Yes`, `"MatchingCoeffBinIndex" = 1`, `"ModuleF0" = "141.175"`, `"DeviceOpenedByEventSystem" = Yes`
  - `"IOUserClientClass" = "AppleHapticsSupportUserClient"`
  - `"TimeStampsMs" = {"AHSStart"=227064, "AKCIAudioResourceManagerFound"=227753, "AFUFWReceived"=235856, "AFUHapticAssetsReceived"=236017, "HapticAssetsSent"=236018, "AKCIFound"=236595, "FirmwareSetUp"=236608}`
  - Children:
    - `AppleFirmwareUpdateKext` (`id 0x10000034c`, `0x10000034d`)
    - **`AHSTemperatureReporter`** (`id 0x1000006ac`, `registered, matched, active`, child `IOHIDEventServiceUserClient` `0x10000070d`)
- **`AHSFirmwareReadyNotifier`**: **absent** in live `ioreg`.
- **`AppleCS42L75Audio`** (`id 0x1000003ad`) → `AppleCS42L75AudioDSP` (`0x10000045d`) → `AppleHapticsAudioInterface` (`AudioKernelClientInterface`, `0x1000006ba`).
- **`AppleActuatorSecondaryAudio`** (`device UID = "Actuator"`, `clock domain = 1885957685`, `supports prewarming = Yes`, `exclusive access owner = 143`, `IOAudio2DeviceUserClient` held by `pid 143, audiomxd`).
- **`AppleAOPAudioButtonHapticDevice`** (`id 0x1000005a9`, `registered, matched, active`).
- **`IODeviceTree:/product`**: `"unique-model" = <"D331pAP">`, `"model" = <"iPhone11,6">`.

### 2.3 Proof of `xpcproxy` Dropping `l8hybrid27.dylib` at Early Boot

1. **Boot timeline (`kern.boottime`, `ps`, `jbboot.log`, `/private/var/tmp/h27-spawn.log`):**
   - `17:35:12`: kernel boot (`kern.boottime`).
   - `17:35:21`: `[lhook-h27] > xpcproxy(com.apple.backboardd) inj=0 h27=1 d=0` → `pid=72`.
   - `17:35:22`: `[lhook-h27] > xpcproxy(com.apple.audiomxd) inj=0 h27=1 d=0` → `pid=143`.
   - `17:35:42`: `l8boot` enables `.lhook_enabled` and restarts `lsd`, `iconservicesagent`, and `SpringBoard` (`pid 36 -> 370`), **leaving `backboardd` (`72`) and `audiomxd` (`143`) untouched**.
2. **`KERN_PROCARGS2` (`ps eww -p 72 -p 143 -p 370`):**
   - `pid 72` (`backboardd`): `XPC_SERVICE_NAME=com.apple.backboardd PATH=... XPC_FLAGS=1 LOGNAME=mobile ...` — **no `DYLD_INSERT_LIBRARIES`**.
   - `pid 143` (`audiomxd`): `XPC_SERVICE_NAME=com.apple.audiomxd PATH=... XPC_FLAGS=9 LOGNAME=mobile ...` — **no `DYLD_INSERT_LIBRARIES`**.
   - `pid 370` (`SpringBoard`): `DYLD_INSERT_LIBRARIES=/usr/lib/lhook:/usr/lib/systemhook.dylib:/usr/lib/l8hybrid27.dylib ...` — **present**.
3. **Mapped image verification (`proc_pidinfo(PROC_PIDREGIONPATHINFO)`):**
   - `pid 72` (`backboardd`): `535` unique mapped paths — **neither `l8hybrid27.dylib` nor `lhook` is mapped**.
   - `pid 143` (`audiomxd`): `21` unique mapped paths (including `/Library/Audio/Plug-Ins/HAL/VirtualAudio.plugin/VirtualAudio`) — **neither `l8hybrid27.dylib` nor `lhook` is mapped**.
   - `pid 370` (`SpringBoard`): `/usr/lib/lhook`, `/usr/lib/systemhook.dylib`, `/usr/lib/l8hybrid27.dylib` all mapped.
4. **Mechanism in `device/launchdhook/lhook.c:815-820,1056-1058` and `24B156` `/usr/libexec/xpcproxy`:**
   - When `session_on == 0 && hybrid27_pid1_active == 1`, `make_child_env_opts()` sets `DYLD_INSERT_LIBRARIES=/usr/lib/l8hybrid27.dylib` without `/usr/lib/lhook`.
   - `/usr/libexec/xpcproxy` (imports `_posix_spawn`, `_posix_spawnp`, `_setenv`) constructs the daemon's job `envp` from `launchd` and invokes `posix_spawn(..., POSIX_SPAWN_SETEXEC, ...)` without `DYLD_INSERT_LIBRARIES`. Because `lhook` was not inserted into `xpcproxy`, `posix_spawn` is not interposed and `l8hybrid27.dylib` is lost before `audiomxd` or `backboardd` executes.

### 2.4 Live Haptics & Vibration Probe + `idevicesyslog`

A read-only diagnostic probe tested both `CoreHaptics` and `AudioServicesPlaySystemSound(kSystemSoundID_Vibrate = 4095)`:

- **`CHHapticEngine.capabilitiesForHardware`**: `supportsHaptics = 1`, `supportsAudio = 1`.
- **`[[CHHapticEngine alloc] initAndReturnError:&err]`**:
  - Client opens Mach XPC connection to `com.apple.audio.hapticd`, sends `configureWithOptions:reply:`, and hits 4 consecutive 1-second XPC timeouts (`AVHapticClient.mm:1138 Initial XPC call to server timed out`, `AVHapticClient.mm:1190 Error Domain=NSCocoaErrorDomain Code=4099` → `com.apple.CoreHaptics Code=4099`).
- **`AudioServicesPlaySystemSound(4095)`**:
  ```
  audiomxd(MediaExperience)[143] <Notice>: -MXSystemSounds- cmsmSystemSoundShouldPlay_block_invoke: SSID = 4095 with systemSoundCategory = Vibrate ... Audio = 0, Vibration = 2
  audiomxd(AudioToolbox)[143]    <Info>:   SSSHapticsPlayer.mm:98   No built-in haptic pattern found for action ID or key 4095
  audiomxd(AudioToolbox)[143]    <Notice>: SSServerImp.cpp:1223     actionID 4095 ... Falling back to legacy path for vibe
  audiomxd(MediaExperience)[143] <Notice>: -FigVibrator_VS- FVSynthEngine_StartVibrationWithPattern: Calling vibeSynthEnginePlay(pattern, intensity(1.000), ...)
  audiomxd(AudioToolbox)[143]    <Error>:  SSServerImp.cpp:1250     Could not start vibe for actionID 4095, error 560559212. Vibe format: legacy plist
  ```
  - Error `560559212` = `0x2169646c` = `'!idl'` (`kAudioServices...` / VibeSynthEngine not initialized).
  - `libVibeSynthEngine.dylib` (`_VibeSynthEnginePlay` at `0x24b42c650`) is a direct wrapper into `AudioToolbox`'s `_HapticServerManager_VibeEnginePlay` (`0x1b2814f7c`), which dispatches to `-[AVHapticServer(VibeSynthEngine) playVibePattern:...]`. Because `AVHapticServer` is `nil` until `HapticServerManager::Initialize()` completes, legacy vibration fails identically to CoreHaptics.
- Also noted in probe syslog (cross-track `audio-playback-capture` / `screen-recording-av`): `audiomxd(AudioToolbox)[143] <Error>: AQMEIO_HAL.cpp:1603 Error -1 (-1) getting output port ID` when creating `VirtualAudioDevice_Default` sessions; zero `VirtualAudio` exceptions or `"VAD - NULL Output"` errors appeared during the haptics probe.

### 2.5 Live Proof That `DYLD_INTERPOSE(IOServiceMatching)` Cannot Intercept `AudioToolbox` DSC Stubs

Executing a read-only test binary with `DYLD_INSERT_LIBRARIES=/usr/lib/l8hybrid27.dylib` (with `AudioToolbox` loaded in the same process):

```
loaded: /usr/lib/l8hybrid27.dylib slide=0x1049ac000
dlopened: /System/Library/Frameworks/AudioToolbox.framework/AudioToolbox slide=0xebf0000
main_binary->IOServiceMatching -> IOProviderClass=AppleHapticsSupportCallan
dlsym(IOServiceMatching) = 0xb04be801049b0af0
dlsym->IOServiceMatching -> IOProviderClass=AppleHapticsSupportCallan
DSC stub 0x1b813f8b0+slide (0x1c6d2f8b0) words: d0eba230 91108210 d61f0200 d4200020
DSC_stub(0x1b813f8b0)->IOServiceMatching -> IOProviderClass=AHSFirmwareReadyNotifier
```

Disassembly of the `24B156` DSC (`dyld_shared_cache_arm64e.14 +0xf8b0` and `.03 +0x7185420`):
```asm
; AudioToolbox HapticServerManager::Initialize() (both 0x1b28a718c and 0x1b28a721c):
0x1b28a7184: adrp x0, 0x1b29db000
0x1b28a7188: add  x0, x0, #0x4aa         ; "AHSFirmwareReadyNotifier"
0x1b28a718c: bl   0x1b813f8b0

; Read-only __TEXT_STUBS branch island (dyld_shared_cache_arm64e.14 +0xf8b0):
0x1b813f8b0: adrp x16, 0x18f585000       ; 0xd0eba230
0x1b813f8b4: add  x16, x16, #0x420       ; 0x91108210 -> 0x18f585420 (IOKit`IOServiceMatching)
0x1b813f8b8: br   x16                    ; 0xd61f0200 (direct jump; zero GOT lookup)
```

For cross-track awareness, the same read-only `__TEXT_STUBS` direct jump pattern appears in:
- `IOMobileFramebuffer::_kern_SwapEnd` (`0x22d459364`: `bl 0x2301199f0` → `adrp+add+br 0x18f579620` `IOConnectCallStructMethod`)
- `AppleKeyStore::__aks_unlock_bag` (`0x243350a28`: `bl 0x2480e3af0` → `adrp+add+br 0x18f5797cc` `IOConnectCallMethod`)
- `isVMM` helper (`0x2c0bebabc`: `bl 0x2c80db100` → `adr+mov+sub+br` `sysctlbyname`)

---

## 3. Binary Compatibility Audit (`24B156` `AudioToolbox` vs. `22H390` `AppleHapticsSupportCallan`)

### 3.1 `24B156` `AudioToolbox` `HapticServerManager::Initialize()` Flow

Complete disassembly of `0x1b28a7168..0x1b28a7254` and `0x1b28a7b34..0x1b28a7b44`:
1. Calls `isVMM` (`0x1b814ffd0` → `0x2c0beba88`, queries `sysctlbyname("kern.hv_vmm_present")`).
2. On bare metal (`isVMM == 0`), branches to `0x1b28a71cc` (`SetupFirmwareReadyObservation`):
   - `IONotificationPortCreate(kIOMainPortDefault)` + `CFRunLoopAddSource(...)`.
   - Calls `IOServiceMatching("AHSFirmwareReadyNotifier")` (`0x1b28a721c`) and `IOServiceAddMatchingNotification(..., "IOServiceFirstMatch", dict, cb_0x1b28157f0, ctx, &iter)` (`0x1b28a724c`).
   - On success (`0x1b28a7b34`), immediately invokes callback `0x1b281548c(ctx, iter)` to arm the iterator; any matched service is released (`IOObjectRelease`) and calls `HapticServerDependencyReadinessObserver::setFWReady(true)` (`0x1b2815254`), then branches back to `0x1b28a7170`.
3. At `0x1b28a7170`, checks `HapticServerManager::HapticsVADRoutedToActuator(devID)` (`0x1b2815010`, verifies an output port of type `'pact'` = `0x70616374` on the haptics VAD), checks `isVMM == 0`, performs an immediate `IOServiceGetMatchingService(..., IOServiceMatching("AHSFirmwareReadyNotifier"))` (`0x1b28a718c`..`0x1b28a71a8`, releasing any match and setting `fwReady = 1`), and updates `observer->setVADRouted(vadRouted)` + `observer->setFWReady(fwReady)`.
4. Once both `mVADRouted` and `mFWReady` are `true`, `checkAndExecuteInternal()` (`0x1b2815794`) invokes `0x1b28155e0`, instantiating `[[AVHapticServer alloc] init]` (`0x1b27dfa50`), loading `hapticengineconfig.plist` (`-[AVHapticServer loadSynthPreset]`, `0x1b27e0e38`), and activating `com.apple.audio.hapticd` + `VibeSynthEngine`.

### 3.2 `AVHapticServer::init`, `loadSynthPreset`, and Power Management Compatibility

- **`-[AVHapticServer loadSynthPreset]` (`0x1b27e0e38..0x1b27e10fc`):**
  - First attempts `/Library/Audio/Tunings/AID<AcousticID>/Haptics/hapticengineconfig.plist` (`PlatformUtilities_iOS::CopyAcousticIDFilePrefix`, `0x1b285bbf0`), and on miss falls back to `/Library/Audio/Tunings/<ProductModel>/Haptics/hapticengineconfig.plist` (`D331p`, present on device with `unique-model = "D331pAP"`).
  - Structural diff of `22H390` `D331p/Haptics/hapticengineconfig.plist` vs. `24B156` `D431/Haptics/hapticengineconfig.plist`: identical top-level keys (`['Events']`), identical 5-event array, **zero** `24B156`-only keys.
- **`AHSPowerInterface` (`0x1b28c228c..0x1b28c2a98`):**
  - Matches `"AHSPowerInterface"` (LEAP-only). On `IO_OBJECT_NULL` (`0x1b28c22b0` → `0x1b28c2974`), logs `"Failed to init AppleHapticsSupportPowerInterfaceResource"` and cleanly constructs `VADPowerBudgetServer` (`vtable 0x1e57f8348`, non-fatal fallback).
- **`CPMSPowerManagerAsync::initializeCPMSForHaptics` (`0x1b27ba174..0x1b27ba274`):**
  - Matches `"AppleHapticsSupport"` (which `AppleHapticsSupportCallan` subclasses) and calls `IORegistryEntryCreateCFProperty(svc, CFSTR("CurrentPower1s"), ...)`. Result is null-checked (`0x1b27ba274: cbz x19, 0x1b27ba360`).

### 3.3 `AppleHapticsSupportUserClient::externalMethod` Parity (`22H390` Callan vs. `24B156` LEAP)

Disassembly of `vtable[168]` (`+0x540`) in both `com.apple.driver.AppleHapticsSupportCallan` (`22H390`, `0xfffffff008e8d304`) and `com.apple.driver.AppleHapticsSupportLEAP` (`24B156`, `0xfffffff008b875f0`, dispatch tables at `0xfffffff007e16830` / `0xfffffff0074d7908` / `0xfffffff0074d7930`) confirms **100% selector & size parity**:

| Selector | `22H390` Callan `(sIn, bIn, sOut, bOut)` | `24B156` LEAP `(sIn, bIn, sOut, bOut)` | Status |
| --- | --- | --- | --- |
| `0` | `(0, -1, 0, -1)` | `(0, -1, 0, -1)` | Match |
| `1` | `(0, -1, 0, 0)` | `(0, -1, 0, 0)` | Match |
| `2` | `(0, 0, 0, -1)` | `(0, 0, 0, -1)` | Match |
| `3` | `(0, 4, 0, 4)` | `(0, 4, 0, 4)` | Match |
| `4` | `(0, 4, 0, 4)` | `(0, 4, 0, 4)` | Match |
| `5` | `(0, 4, 0, 4)` | `(0, 4, 0, 4)` | Match |
| `6` | `(0, -1, 0, 0)` | `(0, -1, 0, 0)` | Match |
| `7` | `(0, 0, 0, -1)` | `(0, 0, 0, -1)` | Match |
| `8` | `(0, 0, 0, -1)` | `(0, 0, 0, -1)` | Match |
| `9` | `(0, 0, 0, -1)` | `(0, 0, 0, -1)` | Match |

*(Note: `AudioToolbox` itself does not open `AppleHapticsSupportUserClient`; it drives the Taptic Engine through `VirtualAudioDevice_Actuator` → `AppleActuatorSecondaryAudio`.)*

### 3.4 `22H390` `AppleHapticsSupportCallan` Firmware Lifecycle vs. `24B156` `AHSFirmwareReadyNotifier`

- In `24B156` `AppleHapticsSupportLEAP`: `AHSFirmwareReadyNotifier` (`0xfffffff008b805b0..0xfffffff008bb7d9c`, `sizeof = 0x88` = `sizeof(IOService)`) is a minimal `IOService` subclass whose `start()` records `FirmwareReadyTimestamp` and calls `registerService(0)` once firmware setup completes.
- In `22H390` `AppleHapticsSupportCallan`:
  1. `AppleHapticsSupport::start()` (`0xfffffff008ea8a7c`) records `"AHSStart"` (`227,064` ms) and immediately calls `registerService(0)` (`0xfffffff008ea8bbc`) on `AppleHapticsSupportCallan` — **9.5 seconds before** firmware download.
  2. When AFU delivers Callan firmware (`AFUFWReceived = 235,856` ms), `firmwareDownloadCallback` (`0xfffffff008ea20c8`) invokes `setupFWSpecificHandlingPolicies()` (`vtable +0x5b0` → `0xfffffff008ea6364`), which instantiates, attaches, and starts **`AHSTemperatureReporter`** (`0xfffffff008ea6550` → `0xfffffff008ea865c`, `IOHIDEventService::start` → `registerService(0)`), and then invokes `attemptFirmwareSetup()` (`0xfffffff008e9a70c`, recording `"FirmwareSetUp"` at `236,608` ms).
  3. **`AHSTemperatureReporter::gMetaClass` static constructor** (`__DATA_CONST,__mod_init_func[12]` at `0xfffffff008e98d78`, `BL OSMetaClass::OSMetaClass` at `0xfffffff008e98da0`, `fo = 0x1e94da0`):
     ```asm
     0xfffffff008e98d78: pacibsp
     0xfffffff008e98d7c: stp  x29, x30, [sp, #-0x10]!
     0xfffffff008e98d80: mov  x29, sp
     0xfffffff008e98d84: adrp x0, 0xfffffff00a4f9000
     0xfffffff008e98d88: add  x0, x0, #0x5f0         ; &AHSTemperatureReporter::gMetaClass
     0xfffffff008e98d8c: adrp x1, 0xfffffff0073f9000
     0xfffffff008e98d90: add  x1, x1, #0xac4         ; "AHSTemperatureReporter"
     0xfffffff008e98d94: adrp x2, 0xfffffff007bb1000
     0xfffffff008e98d98: ldr  x2, [x2, #0xe90]       ; &IOHIDEventService::gMetaClass
     0xfffffff008e98d9c: mov  w3, #0xe8              ; classSize = 0xe8
     0xfffffff008e98da0: bl   0xfffffff008461b0c     ; OSMetaClass::OSMetaClass(...)
     ```
  4. **`AHSTemperatureReporter::MetaClass::alloc()`** (`0xfffffff008e98b60..0xfffffff008e98bc4`):
     ```asm
     0xfffffff008e98b70: adrp x0, 0xfffffff007bb5000
     0xfffffff008e98b74: add  x0, x0, #0x6f0         ; kalloc_type_view (kt_size = 0xe8 >= 0x28)
     0xfffffff008e98b78: mov  w1, #0xe8
     0xfffffff008e98b7c: bl   0xfffffff0084656c4     ; OSObject::operator new(view, size)
     ```
     Verified in `22H390` kernel (`0xfffffff0084656d8..0xfffffff0084656e4`): `OSObject::operator new` checks `(view->kt_size & 0xffffff) >= size` (`cmp x8, x1; b.hs`), so passing `size = 0x28` with `kt_size = 0xe8` takes the typed `kalloc_type_impl` fast path cleanly (identical to `KernelHybridBatteryPackResolver`).

---

## 4. Proposed Phase 2 Architectural Fix

### 4.1 New Semantic Kernel Resolver: `KernelHybridHapticsResolver` (`kernel-hybrid-haptics`)

Hybrid-only (wired into `KernelBootHybridSEPResolver`; non-hybrid `boot-sep` remains completely untouched):

1. **Semantic discovery (zero hardcoded runtime offsets, fail-closed on missing/ambiguous anchors):**
   - Locate fileset entries `com.apple.driver.AppleHapticsSupportCallan` (`__TEXT,__cstring`, `__TEXT_EXEC,__text`, `__DATA_CONST,__mod_init_func`) and `com.apple.kernel` (`__TEXT_EXEC,__text`).
   - Locate unique cstring `"AHSTemperatureReporter"` in Callan's `__TEXT,__cstring`.
   - Locate the unique `__mod_init_func` constructor calling `OSMetaClass::OSMetaClass(&AHSTemperatureReporter::gMetaClass, "AHSTemperatureReporter", superMeta, classSize)` (distinguished from the C1/C2 constructors by `ADRP+ADD x0` immediately preceding `ADRP+ADD x1`, cross-checked against `__DATA_CONST,__mod_init_func`, and verified to finish with `ADRP+ADD+ADD+PACDA+STR x16, [x0]` storing `metaVtabVA`).
   - Locate `AHSTemperatureReporter::MetaClass::alloc()` via `metaVtab[0]` (or unique `ADRP+ADD x0, kallocView; MOV w1, #classSize; BL OSObject::operator new`) and verify `(view.kt_size & 0xffffff) >= 0x28`.
2. **Cave allocation (`34` words = `136` bytes) in `com.apple.kernel.__TEXT_EXEC,__text`:**
   - Inside the longest zero run (`fo = 0xe48b98`, `3,354` words), reserve words **`[1280..1314)`** (`headSlackWords = 1280`, `tailReserveWords = 1920`), strictly disjoint from all existing hybrid caves (`IOGPU [1024..1065)`, `PrivGrant [1536..1657)`, `DevMotion [2816..2856)`, `ExecSetuid [3279..3354)`) and leaving `[2944..3279)` free for other Round 6 resolvers (`ui-compositor-flicker`).
   - Words `[0..26]` (`27` instructions): allocate `0x28` B via `OSObject::operator new(kallocView, 0x28)` (gracefully falling back to original superclass on NULL), zero all `40` B, construct `OSMetaClass(meta, "AHSFirmwareReadyNotifier", origSuper, classSize)`, replace saved `x2` with `meta`, and invoke `OSMetaClass(&AHSTemperatureReporter::gMetaClass, "AHSTemperatureReporter", x2, classSize)`.
   - Words `[27..33]` (`7` words = `28` B): `"AHSFirmwareReadyNotifier\0\0\0\0"`.
   - Patch record #35: replace `BL OSMetaClass::OSMetaClass` at `AHSTemperatureReporter::gMetaClass` init with `BL cave` (`-16.3 MiB`, well within ARM64 `±128 MiB` `BL` range).
   - Full idempotency / already-applied verification and negative-test guards (missing/ambiguous cstring, wrong `kt_size`, non-zero cave, tampered cave, non-Callan kernel fail-closed).

### 4.2 Cleanup & Cross-Track Coordination

- **`device/hybrid27fix/l8hybrid27.c` (coordinated with `@coordinator`, `@screen-recording-av`, `@app-env-compat-capcut`):**
  - Remove the unreachable `IOServiceMatching` interposer (returning `__DATA,__interpose` baseline before other Round 6 additions), along with matching `build.sh` / `README.md` / `Tests/l8hybrid27-tests.py` updates.
- **Cross-track warning for `@app-env-compat-capcut` (`lhook.c`) and `@screen-recording-av` (`l8hybrid27.c`):**
  1. `lhook.c:815-820` (`inj=0, h27=1`) inserts `l8hybrid27.dylib` without `lhook` into `xpcproxy`, causing `xpcproxy` to drop `l8hybrid27.dylib` before execing any early-boot trampolined daemon (`audiomxd`, `backboardd`, etc.). Any daemon that genuinely needs `l8hybrid27.dylib` at early boot requires either `xpcproxy` propagation or post-`l8boot` restart.
  2. Any `DYLD_INTERPOSE` shim targeting a DSC-internal caller (`VideoToolbox` → `dlopen`/`dlsym`, etc.) must first verify that the DSC caller routes through a patchable GOT slot and **not** a direct read-only `__TEXT_STUBS` `adrp+add+br` branch island.

---

## 5. Exact Files to Touch in Phase 2

1. **New resolver & tests (zero overlap with Wave 1 tracks):**
   - `Sources/Liter8Core/Resolvers/Kernel/KernelHybridHapticsResolver.swift` (new)
   - `Tests/Liter8CoreTests/Resolvers/Kernel/KernelHybridHapticsResolverTests.swift` (new — synthetic positive/idempotency/negative tests + exact `22H390` fixture check)
2. **Coordinator-sequenced shared kernel wiring (when Wave 1/2 kernel resolvers are integrated together):**
   - `Sources/Liter8Core/Resolvers/Kernel/KernelPlanResolvers.swift` (append `KernelHybridHapticsResolver().resolve(in: image)` to `KernelBootHybridSEPResolver`)
   - `Sources/Liter8CLI/Support.swift` & `Sources/Liter8CLI/PatchCommands.swift` (register `kernel-hybrid-haptics` CLI target if exposed alongside sibling hybrid resolvers)
   - `Tests/Liter8CoreTests/Resolvers/ReleaseFixtureTests.swift` (update combined `boot-hybrid-sep` record count + assert `kernel.hybrid-haptics.*`)
3. **Coordinated `l8hybrid27` cleanup (only once `l8hybrid27.c` ownership is assigned):**
   - `device/hybrid27fix/l8hybrid27.c`, `device/hybrid27fix/build.sh`, `device/hybrid27fix/README.md`, `Tests/l8hybrid27-tests.py`

---

## 6. Hardware-Unverified Items & Post-Fix Discriminating Test Plan

After rebuilding `boot-hybrid-sep` with `KernelHybridHapticsResolver` and rebooting the device:
1. Verify `ioreg -r -c AHSFirmwareReadyNotifier` returns `AHSTemperatureReporter` (`id` created after `AFUFWReceived`, with `getClassName() == "AHSTemperatureReporter"` and `IOHIDEventServiceUserClient` still attached).
2. Verify `launchctl print user/501/com.apple.audiomxd` reports `"com.apple.audio.hapticd"` with **`active = 1`** on cold boot without manual restart.
3. Run the haptics/vibrate probe and observe both:
   - `CHHapticEngine` init + start + transient haptic pattern returns `ok=1 err=none` (no `4099`) and physically pulses the Taptic Engine;
   - `AudioServicesPlaySystemSound(kSystemSoundID_Vibrate)` returns without `SSServerImp.cpp:1250 error 560559212` and physically vibrates;
   - Keyboard / SpringBoard / Control Center UI haptics trigger physically.
4. Watch `idevicesyslog` specifically for:
   - `HapticsVADRoutedToActuator` (`'pact'` routing on `VirtualAudioDevice_Actuator`) and any interaction with `AQMEIO_HAL.cpp:1603 Error -1 (-1) getting output port ID` (owned by `audio-playback-capture` — if Actuator IO fails to start after `AVHapticServer` activates, capture the exact `AQMEIO_HAL` / `VirtualAudio` error);
   - `AHSPowerInterface` non-fatal fallback (`HapticServer using VAD as underlying power budget server`);
   - Whether `0.75 s` gap between `AFUFWReceived` (`AHSTemperatureReporter` creation) and `FirmwareSetUp` causes any cold-boot error on the first haptic call.
