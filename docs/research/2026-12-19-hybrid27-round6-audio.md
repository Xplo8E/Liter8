# Hybrid iOS 27.2.1 (`24B156`) on `22H390` A12 (`iPhone11,6` / `d331pap`) — Round 6 Audio Playback & Capture Root-Cause Report

Date: 2026-12-19  
Owner: `audio-playback-capture` (Phase 1 research — zero shared source files modified)  
Target under test: `iPhone11,6` (`d331pap`, A12) running `24B156` userland on `22H390` kernel/SEP, booted on Round 5 `1,339`-record `boot-hybrid-sep` + `normal-hybrid-sep` (`Darwin 24.6.0`, booted `2026-12-19 17:35:12`).

---

## 1. Executive Summary

Despite the Round 5 `VirtualAudio` telemetry-trampoline patch (`scripts/hybrid_virtualaudio_fix.py`) being confirmed **deployed and actively loaded** in live `audiomxd` (`PID 143`), audio playback, `PlayAndRecord`, system sounds, and Voice Memos recording all still fail on `d331pap`.

Live hardware probing (`MGGetProductType()`, `AVAudioSession`/`AVAudioEngine`/`AVAudioRecorder`/`AudioServicesPlaySystemSound`, `idevicesyslog`) combined with exhaustive binary diffing of `24B156` vs. `22H390` `VirtualAudio` uncovered the **actual P0 root cause**:

1. **Primary Root Cause (P0) — `24B156` `VirtualAudio` stripped A12 iPhones (`ProductID = 24` `d32`, `ProductID = 25` `d33` = `iPhone11,4`/`iPhone11,6`) from ALL NINE product-configuration factories:**
   - Live `MGGetProductType()` on `iPhone11,6` (`d331pap`) returns `2032616841` (`0x79274589`), which `24B156` `VirtualAudio` (`0x71b2c`) maps to **`ProductID = 25` (`0x19`)** — **NOT** `{104, 105}` as Round 5 assumed.
   - `24B156` `VirtualAudio` still retains `0x71b2c` (`0x79274589 -> 25`, `0x364043be -> 25`, `0xdf28e524 -> 24`), `0x32fb28` (board-prefix builder: `25 -> "d33"`, `24 -> "d32"`), and `0x331f84` (clock-domain table `0x62db98` containing `24, 25`), **but Apple deleted `p = 24, 25` from every downstream dispatch table**:
     1. `0x56024c` (`ProductHasFeature`, table `0x5606c4`): `p=25 -> 0x560564` (returns `0` for all features; `p=26,27,28` use `0x56032c`, bitmask `0x8032`).
     2. `0x11b040` (`getDSPGraphMode`, table `0x11b1fc`): `p=25 -> 0x11b128` (falls through to default **`mode = 3`**, forcing DSPGraph `.dspg` mode AND forcing `AggregateDevice_CommonBase.cpp:2655` speaker-telemetry assertion ON; in `22H390`, `24, 25, 26, 27, 28` all share the legacy AUStrip group, i.e., `24B156` **`mode = 1`** at `0x11b0d8`).
     3. `0x461d50` (`SpeakerSettingsFactory_Aspen.cpp:723`, table `0x1d1cb0`): `p=25 -> 0x462420` (`"Unknown product ID (25): unable to return a valid SpeakerDatabase"`) → `0x462850` sets `[0x784138, 0x78413c] = (0, 1)` and `[0x784140..0x78414c] = (0, 0, 0, 0)` (`g_speaker_has_telemetry_stream = 0`). Because `0x78413c == 1` (neither `2` nor `3`), `0x14ccd8` returns `lo32(x0) = 0`, so **`0x31e97c` returns `0` even with the Round 5 trampoline**, `0x14c08c` returns empty `{}` at `cbz w3`, `AggregateDevice_Common.cpp:122` leaves Speaker telemetry OFF (`[00]` / `[100]`), and `AggregateDevice_CommonBase.cpp:2657` throws `std::runtime_error: "Speaker is in device topology, but telemetry stream usage is off"`!
     4. `0xd2c10` (`PlatformAttributes`, table `0xd3db4`): `p=25 -> 0xd3bb4` (unknown; `22H390` groups `p=24..29` together → `24B156` `0xd3020`).
     5. `0x26e3dc` (`RoutingSettingsFactory_Aspen.cpp:999` RoutingHandlers, table `0x1d09bc`): `p=25 -> 0x26eab8` (`"Product 25 will load the unknown routing handlers"`; `22H390` groups `p=24..29` together → `24B156` `0x26e4e4`). The unknown handlers (`RoutingHandler_PlaybackAndRecord_Unk.cpp` `0x43c7c4`) also pass `w3 = 0` unconditionally.
     6. `0x2c3b9c` (`RoutingSettingsFactory_Aspen.cpp:524` RoutingDatabase, table `0x1d0eac`): `p=25 -> 0x2c43c0` (`"Unknown product ID (25): unable to return a valid RoutingDatabase"`), causing `"All DSP is disabled"` on `Playback` and `"DSPChainConfig:placeholder"` on `PlayAndRecord` & `Record`.
     7. `0x497f70` (`DeviceSettings_Aspen.cpp:86` TransducerDatabase, table `0x1d1fd4`): `p=25 -> 0x498164` (`"Unknown product type 25, returning Unknown Transducer Database"`). In `22H390`, `p=24, 25, 26` share the exact same TransducerDatabase (`0x3f6b9c -> 0x945cc`, `('imic','smic','fmic','lmic')`), which **still exists intact in `24B156` at `p=26` (`0x49821c -> 0x1ecfe4`)**.
     8. `0x394c70` (`ActuatorSettingsFactory_Aspen.cpp`, bitmask `0x394da8`): `22H390` `0x2a80d4` had bitmask `0x400f_7f00_0000` (bits `24, 25, 26, 27, 28, 29, 30, 32, 33, 34, 35, 46`); `24B156` cleared **only** bits `24` and `25` (`0x400f_7c00_0000`), breaking `d33_actuator_general.austrip` loading (**direct cross-dependency with `haptics-vib`**).
     9. `0x20a8f8` (`DeviceSettingsFactory.cpp:242` built-in mic check, table `0x1d0374`): `p=25 -> 0x20aa90` (unknown error log path; all supported iPhones `p=26,27,28,...` take `0x20a97c`).

2. **Why Playback, PlayAndRecord, System Sounds, Camera Audio, and Voice Memos All Fail:**
   - **Playback (`csav`/`imdf`) & System Sounds:** `AggDev 76` (`Speaker`) throws `AggregateDevice_CommonBase.cpp:2657` (`mStreamIsOn: [00]`) → falls back to `Null_Device` (`AggDev 77`/`85`, `"VAD - NULL Output"`). App APIs report success while emitting zero audio to the amp.
   - **`PlayAndRecord` (`cpar`/`imdf`) & Voice Memos:** `AggDev 80` (`Codec` + `Speaker`) throws `AggregateDevice_CommonBase.cpp:2657` (`mStreamIsOn: [100]`) → fallback fails with `RoutingManager.cpp:3687` → `VirtualAudio_PlugIn.mm:3012 Route change failed: nort (1852797556)`. `AVAudioSession` ends up with `inputNumberOfChannels = 0` and empty route; `AURemoteIO.cpp:1109` fails `-10851` (`outf<2 ch, 0 Hz> inf<2 ch, 0 Hz>`), aborting `AVAudioEngine`/recording immediately (matching Voice Memos popping back to the previous screen as soon as Record is pressed).
   - **`Record`-only (`Codec` without `Speaker`, `AggDev 83`) & Camera (`IMG_0008.MOV`):** `AppleCS42L75Audio::enableAudioInput` **does start** (`AudioDeviceStart err 0`, `IsRunning 1`), proving the kernel codec driver is healthy. However, `VirtualAudio` still has `Unknown Transducer Database`, `Unknown RoutingDatabase`, and `DSPGraph chain "placeholder"` (and in our unbundled CLI probe, `tccd[50]` additionally refused `/private/var/tmp/r6_p` with `kTCCErrorDomain Code=2` → `AQIONodeClient: can record: 0`). In Camera.app (`#31`, bundled with TCC), `IMG_0008.MOV` recorded 274 identical 6-byte AAC silence frames.

3. **Proposed Long-Term Architectural Fix:**
   Extend [`scripts/hybrid_virtualaudio_fix.py`](../../scripts/hybrid_virtualaudio_fix.py) to semantically discover and restore `ProductID = 24, 25` (`d32`/`d33`) across all **9** product-configuration factories in `24B156` `VirtualAudio` (8 in-place 4-byte jump-table / bitmask updates + one 4-word `16`-byte cave in `__TEXT` tail padding so `0x41eb5c` passes `getProduct()` dynamically to `0x32fb28` instead of hardcoded `27`, preserving `0x41eb5c`'s own C++ unwind frame and keeping `d421ap` bit-identical), while retaining the Round 5 `0x31ea3c` telemetry-enable trampoline. This preserves 100% of `24B156`'s `VirtualAudio` HAL/MediaExperience/AudioDSPGraph protocol surface while natively loading the already-deployed `D331p` (`d33_*`) tunings.

---

## 2. Live Device Evidence (`iPhone11,6` / `d331pap`, 1,339-Record Round 5 Boot)

### 2.1 Deployment & Process State (Verified via SSH port 2242)

- **Rootfs mount note:** SSH enters RootHide jbroot (`.jbroot-*`); real iOS rootfs is at `/rootfs`.
- **Patched `VirtualAudio` IS deployed and loaded:**
  - `/rootfs/Library/Audio/Plug-Ins/HAL/VirtualAudio.plugin/VirtualAudio`: `7,973,072` B, mtime `Dec 19 17:29`, SHA-256 `c07ad28d746c3851a60c61d4adbc2a1803bdbdb6b04e4a3a34c337019e6182f0` — byte-identical to `work-d331pap-hybrid27/hybrid-bundle/donor-overlay/Library/Audio/Plug-Ins/HAL/VirtualAudio.plugin/VirtualAudio` (Round 5 patched binary, verified 10-word trampoline at `cave_fo = 0x73e000`).
  - `audiomxd` (`PID 143`) started `Dec 19 17:35:22` (after deployment) with `h27=1` confirmed in `/rootfs/var/tmp/h27-spawn.log` (`[lhook-h27] > xpcproxy(com.apple.audiomxd) inj=0 h27=1 d=0`, `rc=0 pid=143`).
  - `/rootfs/usr/lib/l8hybrid27.dylib`: `167,728` B, mtime `Dec 19 17:29`, SHA-256 `7e7b8cbfca6b65b7c09d0f05ea207e4cee4edc8574bcf0941daf3c913654f444`.
  - `launchctl print user/501/com.apple.audiomxd`: `active count = 33`; `"com.apple.audio.hapticd"` still reports **`active = 0`** (tracked by `haptics-vib`).
- **Board audio assets & DT are deployed:**
  - `/rootfs/Library/Audio/Tunings/D331p/{AU,Haptics,Sidetone,VAD,VPV7}` (41 files in `VAD/`, including `d33_speaker_general.austrip`, `d33_bottom_mic_general.austrip`, `d33_back_mic_general.austrip`, `d33_front_mic_general.austrip`, `d33_beam_mic_general.austrip`, `d33_actuator_general.austrip`, `d33_mic_voice_recognition.dspg`, `d33_multicam.dspg`).
  - `/rootfs/System/Library/Audio/Tunings/D331p/AU` and `/rootfs/System/Library/Audio/Tunings/IRs/D331p/d33_XTCIR_default.ir` (`2,404,942` B).
  - `/rootfs/System/Library/PrivateFrameworks/MediaExperience.framework/D331p/` (all 12 plists present, matching `D431/`).
  - `IODeviceTree:/product` has `"unique-model" = <"D331pAP">`; `compatible = <"D331pAP","iPhone11,6","AppleARM">`.
  - No `ProductIDOverride` exists under `/rootfs/{var/mobile,var/root,}/Library/Preferences/*audio*`.
- **Kernel audio hardware (`ioreg`) is healthy and active:**
  - `AppleCS42L75Audio` (`id 0x1000003ad`, `"DeviceAttached" = Yes`, `AppleCS42L75AudioDSP`, `AppleHapticsAudioInterface`).
  - `Codec` (`AppleEmbeddedAudioDevice`, `id 0x10000061d`, `clock domain = 1885957684`, `IOAudio2DeviceUserClient` open).
  - `Speaker` (`AppleEmbeddedAudioDevice`, `id 0x100000697`, `clock domain = 1885957680`, `IOAudio2DeviceUserClient` open, controls `369` `'dsrc'` V/I telemetry and `432` Bottom/Top Speaker).
  - `AppleAOPAudioController` (`id 0x100000586`) with `audio-mca0`, `audio-mca1`, `audio-amp`, `audio-bhap`, `audio-buttonout`, `audio-hw-pcm-audiomgr` all active.
- **MobileGestalt live probe (`mg_pt`, cleaned up after execution):**
  ```text
  MGGetProductType = 2032616841 (0x79274589)
  AcousticID = -1 (0xffffffff)
  DeviceClassNumber = 1
  ```
- **Crash logs:** Zero `audiomxd` / `VirtualAudio` / `VoiceMemos` `.ips` crashes (all recent media crashes `videocodecd-180538.ips`, `mediaanalysisd-181552.ips` are `IOSurfaceShared` `map_shared_pair` `.cold.4` aborts, fixed by `#30`/`#32`).

### 2.2 Live Audio Probe (`r6_audio_probe`) & `idevicesyslog` Evidence (`21,482` Lines)

| Test | Category / API | Client Result | Live `audiomxd` / Kernel Syslog Evidence |
| --- | --- | --- | --- |
| **TEST 1** | `AVAudioSessionCategoryPlayback` + `AVAudioEngine` 440 Hz tone | `setActive=1`, `route OUT` EMPTY, `out_ch=2`, `engine start ok=1`, `completed=1` (silent) | `AggDev 76` (`csav`/`imdf`, `Speaker`): `AggregateDevice_Common.cpp:122 Built StreamUsageMask for input: { 0, 0 }` → `mStreamIsOn: [00]` → `All DSP is disabled:` → **`AggregateDevice_CommonBase.cpp:2657 EXCEPTION: "Speaker is in device topology, but telemetry stream usage is off"`** (L1086–1087) → fallback to `Null_Device` (`AggDev 77`, `"VAD - NULL Output"`, L1121–1169). |
| **TEST 2** | `AVAudioSessionCategoryPlayAndRecord` + `DefaultToSpeaker` + `AVAudioEngine` | `setActive=1`, `in_ch=0 out_ch=2`, `route IN`/`OUT` EMPTY, `inputNode hwFmt sr=0.0 ch=0`, **failed `-10851`** | `AggDev 80` (`cpar`/`imdf`, `Codec` + `Speaker`): `Built StreamUsageMask for input: { 1, 0, 0 }` → `mStreamIsOn: [100]` → `DSPChainConfig:placeholder` (`graph-based: 1`, L7215–7219) → **`AggregateDevice_CommonBase.cpp:2657 EXCEPTION`** (L7408–7409) → `RoutingManager.cpp:3687` → **`VirtualAudio_PlugIn.mm:3012 Route change failed: nort (1852797556)`** (L7456–7457) → `AURemoteIO.cpp:1109 failed: -10851 (outf<2 ch, 0 Hz> inf<2 ch, 0 Hz>)` (L7724, L7843). |
| **TEST 3** | `AVAudioSessionCategoryRecord` + `AVAudioRecorder` | `setActive=1`, `in_ch=1 out_ch=0`, `route IN = Built-In Microphone ch=1`, `isRecording=1`, `peak=-120 dB`, `size=4096 B` | `AggDev 83` (`Codec` only, no `Speaker`): `Built StreamUsageMask for input: { 1 }` → `DSPChainConfig:placeholder` (`graph-based: 1`, L9277–9282) → **`AppleCS42L75Audio::enableAudioInput enable=1 samplerate=44100`** (L12163) → `AudioDeviceStart (err 0)`, `IOProc running (2)` (L12165). Zeroed input in CLI probe additionally hit `tccd[50]: IDENTITY_ATTRIBUTION: Refusing executable path (/private/var/tmp/r6_p) which is not a bundle` (`Code=2`) → `AQIONode.cpp:339 can record: 0` (L2778–2792). |
| **TEST 4** | `AudioServicesPlaySystemSound(1104)` | Silent | Routed to `Null_Device` (`AggDev 85`, `"VAD - NULL Output"`). |

### 2.3 Secondary `audiomxd` / `MediaExperience` Errors Triaged (Including `#28` Queries)

- **`AQMEIO_HAL.cpp:1603 Error -1 (-1) getting output port ID` (46 hits, also reported by `screen-recording-av` `#28`):** Immediately preceded at L274 by `AQMEIO_HAL.cpp:1890 Could not get active ports for audioDeviceID 0x9a` (`VirtualAudioDevice_Default`). Direct downstream symptom of `VirtualAudio` having no active Speaker port after route failure; no separate `AudioToolbox` fix needed.
- **`-CMSessionMgr- cmsCopySupportedMDEProtocolsToSession_block_invoke: Malformed MDESupportedProtocols type, must be of type dictionary in plist` (1 hit, also reported by `#28`):** Triggered at L352–353 right after `runningboardd` services `infoPlistResultForInstance:forKeys:error:` for a client process (`r6_p` / `replayd`) lacking an `MDESupportedProtocols` dictionary in `Info.plist`. Benign non-fatal warning.
- **`VirtualAudio_PlugIn.mm:3776 EXCEPTION (kAudioHardwareIllegalOperationError): "The array specified by kVirtualAudioPlugInRouteConfigurationAllowedPortTypesKey does not contain VirtualAudioPortType."` (24 hits):** Occurs during HAL property queries when `VirtualAudio` has no valid routing/port database active (`Unknown RoutingDatabase` / `Unknown Transducer Database`). Re-verify after restoring `ProductID = 25` tables.
- **`Device_HAL_Common.mm:1011 Driver does not report correct clock domain for the product, setting clock domain to 0`:** Driven by `0x331f84` checking static product list `0x62db98`, which contains `24, 25` in **both** `22H390` and `24B156` (intentional Apple legacy clock-domain drift-compensation path for A12/A13).
- **`AggregateDeviceUtilities.cpp:400 No clock with UID  found!`:** Empty clock UID queried against `{NetworkUplinkClock_UID, ATSAC:...}`; benign when using `Speaker`/`Codec` hardware clock domain.

---

## 3. Binary Root-Cause Analysis (`24B156` vs. `22H390` `VirtualAudio`)

### 3.1 ProductID Identity Proof

Tracing live `MGGetProductType() = 0x79274589` through `24B156` `VirtualAudio` `0x71b2c` (`PlatformUtilities_iOS::GetProductType`) and `22H390` `VirtualAudio` `0xae124`, and decoding `24B156` `0x32fb28` (tuning-filename prefix builder, jump table `0x1d116c`), yields exact agreement across both OS builds:

| `MGGetProductType` | Device / Board | `ProductID` (`va22` & `va24`) | `24B156` `0x32fb28` Prefix |
| --- | --- | --- | --- |
| `0x553ac326` | `d221` (iPhone X) | `23` (`0x17`) | `"d221"` |
| `0xdf28e524` | `iPhone11,2` (`D321` / iPhone XS) | `24` (`0x18`) | `"d32"` |
| **`0x79274589`** / `0x364043be` | **`iPhone11,6` (`D331p`)** / `iPhone11,4` (`D331`, iPhone XS Max) | **`25` (`0x19`)** | **`"d33"`** |
| `0x80bb21e1` | `iPhone12,8` (`D79` / iPhone SE 2) | `26` (`0x1a`) | `"d79"` |
| `0x51bdbe6d` | `iPhone12,3` (`D421` / iPhone 11 Pro) | `27` (`0x1b`) | `"d42"` |
| `0xa2468188` | `iPhone12,5` (`D431` / iPhone 11 Pro Max) | `28` (`0x1c`) | `"d43"` |
| — | `iPhone12,1` (`N104` / iPhone 11) | `46` (`0x2e`) | `"n104"` |

### 3.2 Exhaustive Audit of All ProductID Dispatch Tables (`24B156` vs. `22H390`)

An exhaustive scan of all `131` callers of `getProduct` (`0x17098`), all `16` `ldrsw` ProductID jump tables, and all 64-bit product bitmasks in `24B156` `VirtualAudio` identified **exactly 9 product-configuration factories** where Apple removed `p = 24, 25` (`d32`/`d33`) — and **zero** additional missed sites:

| # | Factory / Function (`24B156`) | Table / Site (`24B156`) | Current `p=24, 25` Target | Exact Reference Target (`24B156`) | `22H390` Parity Proof |
| --- | --- | --- | --- | --- | --- |
| 1 | `ProductHasFeature(p, bit)` (`0x56024c`) | `0x5606c4[p]` (`adr=0x560274`) | `0x560564` (returns `0` for all bits) | **`p=26,27,28` → `0x56032c`** (mask `0x8032`: bits `1,4,5,15` set; bit `0` = `0`) | Matches A13 Aspen iPhones (`p=26,27,28`) |
| 2 | `getDSPGraphMode(p)` (`0x11b040`) | `0x11b1fc[p]` (`adr=0x11b0cc`) | `0x11b128` (`mode = 3`, forces DSPGraph + telemetry assert) | **`p=26,27,28` → `0x11b0d8`** (`mode = 1`: legacy AUStrip + selective `.dspg`) | `va22` `0x49e610` 47-entry list includes `{24, 25, 26, 27, 28}` identically |
| 3 | `SpeakerSettingsFactory_Aspen.cpp` (`0x461d50`) | `0x1d1cb0[p]` (`adr=0x461dc4`) | `0x462420` (`Unknown product ID` → `0x462850`: `0x78413c=1`, `0x784148=0`) | **`p=27,28` → `0x46224c`** (`0x463084`: `'spV0','spI0','spV1','spI1'`, `'BoSt','ToSp'`, `0x784138=2`, `0x78413c=2`, `0x784148=1`) | `va22` `0x3d3fd8` (`p=24,25`) and `0x3d3dc4` (`p=27,28`) call identical `0x3d49dc` with identical constants `(1,2,1,1)` |
| 4 | `PlatformAttributes` (`0xd2c10`) | `0xd3db4[p]` (`adr=0xd2cf8`) | `0xd3bb4` (unknown) | **`p=26,27,28,29` → `0xd3020`** | `va22` `0x178528`: `p=24,25,26,27,28,29` all map identically to `0x177a48` |
| 5 | `RoutingSettingsFactory_Aspen.cpp:999` RoutingHandlers (`0x26e3dc`) | `0x1d09bc[p-9]` (`adr=0x26e434`) | `0x26eab8` (`Product %u will load the unknown routing handlers`) | **`p=26,27,28,29` → `0x26e4e4`** | `va22` `0x2f24ac`: `p=24,25,26,27,28,29` all map identically to `0x2efd74` |
| 6 | `RoutingSettingsFactory_Aspen.cpp:524` RoutingDatabase (`0x2c3b9c`) | `0x1d0eac[p-9]` (`adr=0x2c3be8`) + `0x41eb84` | `0x2c43c0` (`unable to return a valid RoutingDatabase`) | **`p=27` → `0x2c4524` (`0x41eb5c`)** with `0x41eb84` redirected via 4-word cave to pass `getProduct()` to `0x32fb28` (`"d33"`/`"d32"`/`"d42"`) | `0x41eb5c` (`d42`) and `0x41ec4c` (`d43`) differ solely in `mov w1, #27` vs `#28` before `bl 0x32fb28`; `0x167fd4` gates all DSPGraph-only chains on `getDSPGraphMode == 3` (`!= 1`), so `p=25` resolves `d33_*.austrip` + existing `d33_*.dspg` |
| 7 | `DeviceSettings_Aspen.cpp:86` TransducerDatabase (`0x497f70`) | `0x1d1fd4[p-9]` (`adr=0x497f98`) | `0x498164` (`returning Unknown Transducer Database`) | **`p=26` → `0x49821c`** (`0x1ecfe4 -> 0x1ed060`, `('imic','smic','fmic','lmic')`) | `va22` `0x3f75a8`: `p=24,25,26` share identical `0x3f6b9c -> 0x945cc` (`0x49d930 == 0x62b950` in `va24`) |
| 8 | `ActuatorSettingsFactory_Aspen.cpp` (`0x394c70`) | `0x394da8` bitmask (`mov x10, #0x7c000000`) | bit `24,25` = `0` → `0x394f68` (unknown error) | **`0x7c000000 -> 0x7f000000`** (`0x400f_7f00_0000`), routing `p=24,25` to `0x39520c(p)` → `0x32fb28(p)` + `"_actuator_general"` (`d33_actuator_general.austrip`) | `va22` `0x2a80d4` is literally `mov x10, #0x7f000000; movk x10, #0x400f, lsl #32` |
| 9 | `DeviceSettingsFactory.cpp:242` built-in mic check (`0x20a8f8`) | `0x1d0374[p]` (`adr=0x20a96c`) | `0x20aa90` (unknown product error) | **`p=26,27,28` → `0x20a97c`** (returns `0`, standard iPhone built-in mic) | All iPhones (`9,10,17..20,26..36`) take `0x20a97c` |

*Note on secondary jump tables:* When `ProductHasFeature(p, 0) == 0` (true for `0x56032c`, mask `0x8032` bit 0 = `0`), the alternate `bit0 == 1` jump tables (`0xd40d8`, `0x11b3a4`, `0x1d0698`, `0x1d0b88`, `0x1d14cc`, `0x1d198c`, `0x1d2160`) are unreachable for `p = 24, 25, 26, 27, 28`.

### 3.3 Why Round 5's `0x31ea3c` Patch Alone Failed — and Why Keeping It Still Helps

1. On `p = 25` without the 9-factory fix above, `SpeakerSettingsFactory` ran `0x462850` leaving `0x78413c = 1` and `0x784148 = 0`. Both `0x14ccd8` and `0x31e97c` therefore returned `lo32(x0) = 0` (`x19 & ~2 != 1` at `0x31ea4c`), causing `0x14c08c` to return `{}` at `cbz w3`, leaving Speaker telemetry OFF while `getDSPGraphMode(25) == 3` unconditionally triggered `AggregateDevice_CommonBase.cpp:2657`.
2. **After** restoring `p = 25` to `mode = 1` (`0x11b0d8`) and `SpeakerDB` `0x46224c` (`0x78413c = 2`, `0x784148 = 1`):
   - `0x14ccd8` sees `0x78413c == 2`, `0x45ac4() == 0` → returns `x0 = 1, x1 = 1` → `Playback` (`0x1398c8`) passes `w3 = 1` to `0x14c08c` → returns `[2, 0]` → **`mStreamIsOn = [10]`** (telemetry ON).
   - `PlayAndRecord` (`0x106de4 -> 0x31e97c`) receives `x19 = 1`, `mode = 1`, `0x45ac4() == 0` → returns `x0 = 1, x1 = 1` → passes `w3 = 1` to `0x14c08c` → returns `[0, 2, 0]` → **`mStreamIsOn = [110]`** (mic + telemetry BOTH ON).
   - Retaining the Round 5 `0x31ea3c` trampoline additionally keeps `0x31e97c` consistent with `0x138a34..0x138ae0` for the special `{pvbg, pvgc, pvvi, pvov, bisi, rmcv}` categories where `mode == 1` with `0x784148 == 1` would otherwise diverge.

### 3.4 Architecture Trade-off: Patching `24B156` `VirtualAudio` vs. Donor `22H390` `VirtualAudio`

We also tested `22H390` `VirtualAudio` (`va22`, `6,820,592` B) directly against live `24B156` via a read-only `dlopen(RTLD_NOW)` probe (cleaned up immediately):
- `va22` **does** pass `dlopen(RTLD_NOW)` on `24B156` (`New_VirtualAudio_PlugIn` resolves with zero missing symbols).
- **However**, `24B156` `VirtualAudio` adds **44 new `kVirtualAudio*` properties/keys** (including `kVirtualAudioPlugInPropertyDeleteVAD`, `kVirtualAudioPlugInPropertyConnectedPortsWithDeviceForRouteConfiguration`, `kVirtualAudioPlugInPropertyAvailableSubPortsForRouteConfiguration`, `kVirtualAudioDevicePropertyDSPConfig`, `kVirtualAudioDevicePropertyMicMode`, `kVirtualAudioDevicePropertyStereoInputOrientation`, `kVirtualAudioDeviceTypeMusic`/`LowLatency`/`PerAppAirPlay`, `AudioDSPGraph.framework`, `HearingModeService`, `RemoteProcessingBlock`) that `24B156` `MediaExperience`/`CoreAudio`/`AudioToolbox` query directly.
- **Decision:** **Option A (semantic restoration of `ProductID = 24, 25` in `24B156` `VirtualAudio`)** is the proper long-term fix because it maintains 100% `24B156` HAL/MediaExperience/AudioDSPGraph protocol parity while cleanly restoring Apple's own A12 `d32`/`d33` configuration paths and using the real `D331p` tunings. Option B (`va22` donor) is not recommended unless post-fix hardware verification uncovers an irreconcilable `24B156`-only DSP/tunings break.

---

## 4. Proposed Phase 2 Implementation Plan

### 4.1 Semantic Patch Design (Zero Hardcoded Runtime Offsets)

Extend [`scripts/hybrid_virtualaudio_fix.py`](../../scripts/hybrid_virtualaudio_fix.py) with an A12 (`d32`/`d33`, `ProductID = 24, 25`) product-restoration pass alongside the existing `0x31ea3c` telemetry-enable trampoline:

1. **Semantic anchor discovery (fail-closed on missing, duplicate, or out-of-range matches):**
   - Existing `ASSERT_CSTRING` anchor → `getProduct` (`0x17098`), `getDSPGraphMode` (`0x11b040`), `initSpeakerSettings` (`0x73c78`), `telemetry_flag` (`0x784148`), `enable_site` (`0x31ea3c`).
   - From `initSpeakerSettings` → `bl getProduct; bl SpeakerSettingsFactory` (`0x461d50`) → `ldrsw` jump table (`0x1d1cb0`, verify `p=25` targets the `"Unknown product ID"` log block and `p=27,28` agree).
   - From `getDSPGraphMode` → `mov w1, #0; bl ProductHasFeature` (`0x56024c`) + `getDSPGraphMode`'s `0x11b1fc` jump table (`p=25` currently default `mode=3`, `p=26,27,28` agree on `mode=1`).
   - From `ProductHasFeature` → `ldrsw` jump table (`0x5606c4`, verify `p=25` targets default and `p=26,27,28` agree).
   - Unique oslog string `"Product %u will load the unknown routing handlers"` → `RoutingHandlersFactory` (`0x26e3dc`) → `sub w16, wR, #9` jump table (`0x1d09bc`, verify `p=25` targets error log and `p=26,27,28` agree).
   - Unique oslog string `"Unknown product ID (%d): unable to return a valid RoutingDatabase"` → `RoutingDatabaseFactory` (`0x2c3b9c`) → `sub w16, wR, #9` jump table (`0x1d0eac`, verify `p=25` targets error log; follow `p=27` entry → `bl buildRDB_d42` `0x41eb5c`, verify exact `bl base; sub x0, x29, #0x38; mov w1, #27; bl getBoardPrefix` sequence, verify `getBoardPrefix` `0x32fb28` maps `24 -> "d32"` and `25 -> "d33"`).
   - Unique oslog string `"Unknown product type %u, returning Unknown Transducer Database"` → `TransducerDBFactory` (`0x497f70`) → `sub w16, wR, #9` jump table (`0x1d1fd4`, verify `p=25` targets error log and `p=26` calls `0x1ecfe4` loading `('imic','smic','fmic','lmic')`).
   - Unique oslog string `"ActuatorSettingsFactory_Aspen.cpp"` → `ActuatorSettingsFactory` (`0x394c70`) → unique `mov x10, #0x7c000000; movk x10, #0x400f, lsl #32; tst x9, x10` site (`0x394da8`, verify target calls `getBoardPrefix` + `"_actuator_general"`).
   - Unique oslog string `"Product: %u does not support built in mics"` → `DeviceSettingsFactory` (`0x20a8f8`) → `ldrsw` jump table (`0x1d0374`, verify `p=25` targets unknown error and `p=26,27,28` agree).
   - Unique string `"ProductID %u needs to be added to platform attributes"` → `PlatformAttributes` (`0xd2c10`) → `ldrsw` jump table (`0xd3db4`, verify `p=25` targets unknown and `p=26,27,28` agree).

2. **Exact patches emitted (all guarded & idempotent, atomic write + ad-hoc `ldid` re-sign):**
   - 7 in-place 4-byte jump-table updates for `p = 24, 25`:
     - `ProductHasFeature[24,25] <- [27]`
     - `getDSPGraphMode[24,25] <- [27]`
     - `SpeakerSettingsFactory[24,25] <- [27]`
     - `PlatformAttributes[24,25] <- [27]`
     - `RoutingHandlersFactory[24-9,25-9] <- [27-9]`
     - `TransducerDBFactory[24-9,25-9] <- [26-9]`
     - `DeviceSettingsFactory[24,25] <- [27]`
     - `RoutingDatabaseFactory[24-9,25-9] <- [27-9]`
   - 1 in-place 4-byte bitmask update in `ActuatorSettingsFactory`: `mov x10, #0x7c000000` (`0xD2AF800A`) → `mov x10, #0x7f000000` (`0xD2AFE00A`).
   - 1 tiny 4-word (`16`-byte) cave in `__TEXT` tail padding (`0x73e028`, immediately after the 10-word `0x31ea3c` trampoline at `0x73e000`), redirected from `0x41eb84` (`b cave_prefix; nop`):
     ```asm
     cave_prefix:
       bl  getProduct         ; fast cached read of ProductID (preserves x19..x29, no throw)
       mov w1, w0             ; w1 = actual ProductID (25 -> "d33", 24 -> "d32", 27 -> "d42")
       sub x0, x29, #0x38     ; restored original instruction
       b   0x41eb8c           ; return to `bl getBoardPrefix` inside 0x41eb5c's own unwind frame
     ```
     Because `0x41eb5c` executes `bl getBoardPrefix` and `bl finalizeRoutingDB` at their original addresses, its C++ exception landing pad (`0x41ec38`) and `__unwind_info` / `__gcc_except_tab` remain 100% intact, and `iPhone12,3` (`d42`, `p=27`) retains bit-identical behavior.
   - Keep existing 10-word `0x31ea3c` telemetry-enable trampoline (upgrading idempotency check to recognize both unpatched `24B156`, Round 5 telemetry-only patched `24B156`, and fully Round 6 patched `24B156`!).

### 4.2 Exact Files to Touch in Phase 2

1. [`scripts/hybrid_virtualaudio_fix.py`](../../scripts/hybrid_virtualaudio_fix.py) — add semantic A12 (`p = 24, 25`) 9-factory restoration + 4-word dynamic `getBoardPrefix` cave + seamless upgrade from Round 5-patched binary + strict fail-closed guards.
2. [`Tests/test_hybrid_virtualaudio_fix.py`](../../Tests/test_hybrid_virtualaudio_fix.py) — synthetic unit tests, negative fail-closed tests (missing/duplicate anchors, wrong pre-image, tampered cave, non-zero padding), idempotency + upgrade-from-Round-5 test, and exact `24B156` / `22H390` fixture verification.
3. Optional coordinator/Wave-2 wiring: [`scripts/hybrid_rootfs.py`](../../scripts/hybrid_rootfs.py) (currently owned by `screen-recording-av` in Wave 1 — do **not** edit in parallel; coordinate staging of patched `VirtualAudio` into `donor-overlay/` cleanly).

---

## 5. Cross-Dependencies & Hardware-Unverified Risks

### 5.1 Cross-Track Dependencies

- **`haptics-vib` (CRITICAL):** Factory #8 (`ActuatorSettingsFactory_Aspen.cpp`, `0x394da8`) was rejecting `ProductID = 25` (`d331pap`) and failing to load `d33_actuator_general.austrip`. Fixing `VirtualAudio` restores actuator tuning loading in `audiomxd` alongside `haptics-vib`'s `hapticd` startup fix.
- **`screen-recording-av` (`#28`):** Answers `#28`'s two queries — `AQMEIO_HAL.cpp:1603` (`Error -1 getting output port ID`) is a downstream symptom of `VirtualAudio` having no active Speaker route, and `Malformed MDESupportedProtocols` is a benign missing-Info.plist-key warning on `replayd`/CLI processes. Fixing `VirtualAudio` also restores system audio capture / playback for Screen Recording.
- **`camera-isp-video` (`#31`):** Explains why `IMG_0008.MOV` had 274 identical 6-byte AAC silence frames (`VirtualAudio` had `Unknown Transducer Database` + `Unknown RoutingDatabase` + `PlayAndRecord` `nort` failure).
- **`app-env-compat-capcut` (`#24`):** Keep `audiomxd` in `add_hybrid27` scope (already confirmed in Wave 1 `#34`).

### 5.2 Hardware-Unverified Items to Watch on Post-Fix Re-Test

The following cannot be proven statically and **must** be verified on live `d331pap` after deploying the Round 6 patched `VirtualAudio` and restarting `audiomxd` / rebooting:

1. **Speaker output (`Playback`, `SystemSound`, `PlayAndRecord`):** Confirm `AggregateDevice_CommonBase.cpp:2657`, `"VAD - NULL Output"`, `VirtualAudio_PlugIn.mm:3012 (nort)`, `AQMEIO_HAL.cpp:1603`, and `VirtualAudio_PlugIn.mm:3776` all disappear, `d33_speaker_general.austrip` loads cleanly, and audible sound plays through both bottom and top speakers.
2. **Microphone capture & Voice Memos:** Confirm `AVAudioEngine` in `PlayAndRecord` succeeds (no `-10851`, non-zero `inputNumberOfChannels` and `48 kHz`/`44.1 kHz` `inputNode` format), Voice Memos records and plays back real non-silent audio without popping back to the previous screen, and Camera video recording captures non-silent audio.
3. **Actuator tuning (`d33_actuator_general.austrip`):** Confirm `ActuatorSettingsFactory_Aspen.cpp` loads cleanly without errors for `ProductID = 25`.
4. **VoiceProcessing (`VPV7` vs `VPV8`):** `/Library/Audio/Tunings/D331p/` contains `VPV7` while `24B156` `D431/` contains `VPV8`. Phone/FaceTime/VoIP `VoiceProcessingIO` (`vpio`) remains **unverified** until tested on hardware post-fix.
5. **Bluetooth / AirPlay / CarPlay routes:** Remain **unverified** until tested on hardware post-fix.
