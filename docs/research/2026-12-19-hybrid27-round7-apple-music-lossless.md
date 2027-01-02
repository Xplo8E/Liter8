# Hybrid iOS 27.2.1 (`24B156`) on `22H390` A12 (`iPhone11,6` / `d331pap`) — Round 7 Apple Music Lossless Investigation

Date: 2026-12-19  
Owner: `apple-music-lossless` (Phase 1 research — read-only on repo source and device config; temporary probes cleaned up via `trap`)  
Target under test: `iPhone11,6` (`d331pap`, A12) running `24B156` userland on `22H390` kernel/SEP, booted on the `2,051`-record `boot-hybrid-sep` + `normal-hybrid-sep` build (`Darwin 24.6.0`, booted `2026-12-19 19:40`).

---

## 1. Executive Summary

**Status: Lower audio/ALAC/HLS/VirtualAudio stack is PROVEN 100% healthy; exact Apple Music Lossless failure point is NOT YET OBSERVED live (requires a live `idevicesyslog` capture while pressing Play on a Lossless track in `Music.app`).**

Controlled live hardware probes ruled out decoder, container, sample-rate, bit-depth, HLS `fMP4` streaming, `VirtualAudio`, `DSPChain`, and kernel speaker driver defects:

- Round 6 `VirtualAudio` patch (`71bab925e0491462cd6a8b29461d6a361385e05befed0cd44ef2fc286473988e`) is live and healthy (`d33_speaker_general` and `d33_actuator_general` DSP chains load cleanly; `AudioDeviceStart (err 0)`; zero `AggregateDevice_CommonBase.cpp:2657`, `"VAD - NULL Output"`, `nort`, or `-10851` errors).
- **Local unencrypted ALAC `.m4a`** (`44.1/16`, `48/24`, `96/24`, `192/24`, plus `aac_44k_16` control) passes 100% via `ExtAudioFileRead` (32-bit float & 24-bit int), `AVAudioFile`, `AVAudioPlayer`, `AVPlayer`/`AVURLAsset`, and `AVAudioEngine`.
- **Unencrypted HTTP HLS `fMP4` ALAC** (`48/24`, `96/24`, `192/24`, plus `hls_aac` control) passes 100% end-to-end through `mediaparserd` → `mediaplaybackd` (`FigStreamPlayer` / `AudioQueueNewOutput('alac', 4096 fpp)`) → out-of-process `AudioConverterService` (`ACAppleLosslessDecoder.cpp:681`) → `audiomxd` → `VirtualAudio` → `Speaker`, with `AudioQueueStartWithFlags` `err=0`, `AudioConverterService` dispose `status 0`, and `sampleTime` advancing at every rate.

Therefore, the Apple Music Lossless failure lies **above** raw ALAC decoding and `VirtualAudio` output — in the **Apple Music Lossless / FairPlay Streaming (`EnhancedAudioSharedKeys` / `lskdd` / `fairplayd.H2` / `FairPlayIOKit`) / `AudioConverterService` injection / `Music.app` (`MediaPlaybackCore`)** layer.

Because `Music.app` was not running during this read-only session and zero `Music`/`audiomxd`/`AudioConverter`/`lskdd`/`fairplay`/`adid`/`absd` `.ips` crashes exist on disk, **we do not claim a root cause or propose a speculative patch yet.** Three concrete, evidence-backed suspects are queued for one discriminating live repro capture.

---

## 2. Primary Live & Binary Evidence

### 2.1 Deployed Audio & FairPlay Runtime State

- **Live `VirtualAudio`:** `/Library/Audio/Plug-Ins/HAL/VirtualAudio.plugin/VirtualAudio` (`7,973,072` B, `Dec 19 19:36`, SHA-256 `71bab925e0491462cd6a8b29461d6a361385e05befed0cd44ef2fc286473988e`) matches `work-d331pap-hybrid27/hybrid-bundle/donor-overlay/Library/Audio/Plug-Ins/HAL/VirtualAudio.plugin/VirtualAudio` (Round 6 patched binary).
- **Hardware formats (`ioreg`):**
  - `Speaker` (`CS35L27`, `AppleEmbeddedAudioDevice`, `id 0x100000632`): `48000 Hz` (Q32.32 `206158430208000`) `lpcm` (`1819304813`), output streams available in **16-bit (`flags=12`), 20-bit (`flags=4`), and 24-bit (`flags=4`)**, 2 ch; input telemetry streams 16/20/24-bit, 4 ch; `exclusive access owner = 142` (`audiomxd`).
  - `Codec` (`CS42L75`, `AppleEmbeddedAudioDevice`, `id 0x100000612`): `24-bit` `lpcm` across `16000 / 24000 / 32000 / 44100 / 48000 Hz` (output 1 ch, input 4 ch).
- **Board audio tunings:** `/Library/Audio/Tunings/D331p/{AU,Haptics,Sidetone,VAD,VPV7}` (41 files in `VAD/`, including `d33_speaker_general.austrip` and `d33_actuator_general.austrip`), `/System/Library/Audio/Tunings/D331p/AU/d33-aumx-3dem-appl.aupreset`, `/System/Library/Audio/Tunings/IRs/D331p/d33_XTCIR_default.ir` (`2,404,942` B), and `/System/Library/PrivateFrameworks/MediaExperience.framework/D331p/` (13 plists) are all intact.
- **Audio/FairPlay daemons & launchd status:**
  - `com.apple.audiomxd` (`pid 142`, running, `active count = 34`, `h27=1` in `/var/tmp/h27-spawn.log`)
  - `com.apple.mediaplaybackd` (`pid 558`, running, `active count = 29`)
  - `com.apple.mediaparserd` (`pid 606`, running)
  - `com.apple.fairplayd.H2` (`pid 105`, running, `runs = 1`, `h27=1`)
  - `com.apple.lskdd` (`pid 2708`, running, `runs = 3`, `last exit reason = JETSAM_REASON_MEMORY_LONGIDLE_EXIT`; `_LimitLoadFromDeviceTree = "device-supports-gf2"`)
  - `com.apple.fairplaydeviceidentityd` (`pid 2782`, running, `runs = 3`, `last exit reason = JETSAM_REASON_MEMORY_LONGIDLE_EXIT`)
  - `com.apple.adid` (`pid 282`, running, `runs = 1`, `h27=1`)
  - `com.apple.absd` (idle, not running)
  - `AudioConverterService.xpc` (2 instances: `pid 1662`, `pid 2731`; `AudioConverterHardenedService.xpc` and `AudioConverterHighCapacityService.xpc` also exist under `/System/Library/Frameworks/AudioToolbox.framework/XPCServices/`)
- **Crash reports:** Zero `.ips` crashes for `Music`, `audiomxd`, `VirtualAudio`, `AudioConverter*`, `mediaplaybackd`, `mediaparserd`, `lskdd`, `fairplayd.H2`, `fairplaydeviceidentityd`, `adid`, or `absd` (including `Retired/`). Only media crashes present are `mediaanalysisd` (`IOSurface` / `PHAssetResourceRequest` memory exception, tracked separately).

### 2.2 Controlled Local ALAC Probe (`r7_alac_probe`, `EXIT_RC=0`, cleaned up)

Generated on host with `afconvert` from 0.5 s 440 Hz stereo sine WAVs (`16-bit`/`24-bit`); tested on live `d331pap` (`MG ProductType=iPhone11,6 HWModelStr=D331pAP`) with `volume = 0.0`:

- `AudioFormatGetProperty(kAudioFormatProperty_Decoders)`: `'alac'` → `1` decoder (`adec`/`alac`/`appl`); `'aac '` → `1` decoder (`adec`/`aac `/`appl`).
- `AVAudioSessionCategoryPlayback` (`setActive:YES`): `sr=48000.0`, `outCh=2`, `maxOutCh=2`, `route OUT: type=Speaker ch=2`. `setPreferredSampleRate(44100/48000/96000/192000)` all returned `ok=1 actualSR=48000.0 err=nil` (expected: `CS35L27` internal speaker clock is fixed 48 kHz; higher rates are resampled cleanly).

| File | `ExtAudioFileRead` (32f / 24i) | `AVAudioFile` | `AVAudioPlayer` | `AVURLAsset` / `AVPlayer` |
| --- | --- | --- | --- | --- |
| `aac_44k_16.m4a` (control) | `st=0`, 4096 fr, nonzero `32640` / `31564` | `ok=1 peak=0.2617` | `prep=1 play=1 isPlaying=1 t=0.080` | `playable=1 itemStatus=1 rate=1.00 t=0.189 err=nil` |
| `alac_44k_16.m4a` | `st=0`, 4096 fr, nonzero `23884` / `16254` | `ok=1 peak=0.2500` | `prep=1 play=1 isPlaying=1 t=0.082` | `playable=1 itemStatus=1 rate=1.00 t=0.199 err=nil` |
| `alac_48k_24.m4a` | `st=0`, 4096 fr, nonzero `32026` / `24348` | `ok=1 peak=0.2500` | `prep=1 play=1 isPlaying=1 t=0.080` | `playable=1 itemStatus=1 rate=1.00 t=0.197 err=nil` |
| `alac_96k_24.m4a` | `st=0`, 4096 fr, nonzero `32028` / `24338` | `ok=1 peak=0.2500` | `prep=1 play=1 isPlaying=1 t=0.083` | `playable=1 itemStatus=1 rate=1.00 t=0.191 err=nil` |
| `alac_192k_24.m4a` | `st=0`, 4096 fr, nonzero `32006` / `24380` | `ok=1 peak=0.2500` | `prep=1 play=1 isPlaying=1 t=0.083` | `playable=1 itemStatus=1 rate=1.00 t=0.193 err=nil` |

- `AVAudioEngine` at `48000`, `96000`, `192000 Hz`: all `engine start ok=1 outFmt=48000.0 Hz ch=2 err=nil`.
- Syslog (`51,247` lines): `VirtualAudio` loaded `DSPChainConfig:d33_speaker_general` and `DSPChainConfig:d33_actuator_general`; `AudioDeviceStart (err 0)` on `VirtualAudioDevice_Default` (`IOProc` state `running (2)`); zero Round 5/6 exceptions. (`VirtualAudio_Device.cpp:3463` logged a benign debug message when rejecting `44100 Hz` on the 48 kHz speaker.)

### 2.3 Controlled Unencrypted HLS `fMP4` ALAC Probe (`r7_hls_probe`, `EXIT_RC=0`, cleaned up)

Generated with `ffmpeg -f hls -hls_segment_type fmp4 -hls_fmp4_init_filename init.mp4` (`TARGETDURATION:1`) and served over `127.0.0.1` HTTP to `AVPlayer`:

| HLS Stream | `AVPlayer` Result | `AudioConverterService[1662]` | `AudioQueueStartWithFlags` | `AudioQueueGetCurrentTime` (`err=0`) |
| --- | --- | --- | --- | --- |
| `hls_aac` (`44.1 kHz` AAC) | `itemStatus=1 rate=1.00 t=0.292 err=nil` | `ACMP4AACBaseDecoder` → dispose `status 0` | `err=0` | `sampleTime = -5041 → 13787 → 26112` |
| `hls_48` (`48 kHz` 24-bit ALAC) | `itemStatus=1 rate=1.00 t=0.286 err=nil` | `ACAppleLosslessDecoder` → dispose `status 0` | `err=0` | `sampleTime = -5514 → 14748 → 28458` |
| `hls_96` (`96 kHz` 24-bit ALAC) | `itemStatus=1 rate=1.00 t=0.284 err=nil` | `ACAppleLosslessDecoder` → dispose `status 0` | `err=0` | `sampleTime = -11055 → 28859 → 56814` |
| `hls_192` (`192 kHz` 24-bit ALAC) | `itemStatus=1 rate=1.00 t=0.282 err=nil` | `ACAppleLosslessDecoder` → dispose `status 0` | `err=0` | `sampleTime = -22149 → 57996` |

Note: `hls_syslog.txt` (`20,531` lines) contained only expected/benign probe warnings (`Malformed MDESupportedProtocols`, `cmsmGetA2DPPort` nil, `PlayerServerXPC -12860` / `FSTL -19690` / `HLS-FASB -15514` non-fatal stream notices). Neither probe reproduced `proactive-audit-r7`'s `MEMixerChannel.cpp GetParameters unimplemented for param 14`.

### 2.4 Apple Music Preferences & FairPlay Key State (Sensitive Values Redacted)

- `/var/mobile/Library/Preferences/com.apple.mobileipod.plist` (mtime `Dec 19 22:27`):
  - `EnhancedAudioAvailable = True`
  - `ShowLosslessAudio = True`
  - `MusicDownloadResolution = '48000'` (Lossless)
  - **`MusicHighBandwidthResolution = '256'`** (Wi-Fi streaming currently set to High Quality 256 kbps AAC, not Lossless)
- `/var/mobile/Media/Music/Downloads/` is empty; `/var/mobile/Media/Music/Cache/` holds one AAC `.m4p` (`8,608,700` B, `Dec 19 17:47`, plist key `sinfs`).
- FairPlay key timestamps:
  - `/var/mobile/Library/FairPlay/iTunes_Control/iTunes/IC-Info.sids`: `Dec 19 17:47` (updated on `24B156`).
  - `/var/mobile/Library/FairPlay/iTunes_Control/iTunes/IC-Info.sisv`: `Dec 17 10:23` (`22H390`).
  - **`/var/mobile/Media/EnhancedAudioSharedKeys/ic-key-11711224381910920077d.dat` (`5,140` B): `Dec 17 21:25` (`22H390`, NOT refreshed on `24B156`).**
- `ioreg`: `com_apple_driver_FairPlayIOKitUserClient` is actively opened by `lskdd[2708]` (1 client) and `fairplaydeviceidentityd[2782]` (2 clients).

---

## 3. Ranked Unverified Suspects & Discrimination Plan

| Rank | Suspect | Evidence | Discriminating Check (Live `Music.app` Repro) |
| --- | --- | --- | --- |
| **1** | **FairPlay Streaming / `EnhancedAudioSharedKeys` / `lskdd` / `FairPlayIOKit` ABI drift** (`24B156` userland on `22H390` kernel) | Apple Music Lossless uses `cbcs`/FPS-encrypted HLS `fMP4` `alac` + `EnhancedAudioSharedKeys` (`ic-key-*.dat`, still dated `Dec 17` pre-hybrid27), unlike AAC `.m4p` (`sinfs`, `IC-Info.sids` updated `Dec 19`). `com.apple.driver.FairPlayIOKit` grew significantly from `22H390` (`__TEXT_EXEC` `1,888,580` B, `__DATA` `29,648` B) to `24B156` (`__TEXT_EXEC` `2,340,736` B, `__DATA` `60,760` B). | Capture `idevicesyslog` filtered on `Music|mediaplaybackd|mediaparserd|audiomxd|AudioConverter|lskdd|fairplay|adid|absd|AVContentKey` while switching Streaming Audio Quality to Lossless (and Hi-Res Lossless) and pressing Play on a Lossless track; look for FPS / `lskdd` / `FairPlay` `err=-42xxx` / `kIOReturn*` / `EnhancedAudioSharedKeys` errors. |
| **2** | **`lhook` / ElleKit injection into `AudioConverterService` (and missing deny entries for `lskdd`, `fairplaydeviceidentityd`, `adid`, `absd`)** | `syslog.txt` proved **`AudioConverterService(lhook)[8228] <Error>: Liter8: ElleKit loaded pid=8228 executable=AudioConverterService`**. `AudioConverterService` carries `com.apple.developer.hardened-process`, `com.apple.private.FairPlayIOKitUserClient.access`, `com.apple.private.scodec-user-client.access`, `fairplay-client = 883412483`, and `lskdd-client = 898061433`. Only `fairplayd` and `fairplayd.H2` are in `device/launchdhook/lhook.c:156-163` (`kDefaultDeny`); `lskdd`, `fairplaydeviceidentityd`, `adid`, `absd`, and `AudioConverter*Service` are omitted. | Check in the live Music Lossless repro syslog whether `AudioConverterService` / `AudioConverterHighCapacityService` / `lskdd` fails FairPlay/XPC validation, `CS_VALID`, or `FairPlayIOKitUserClient` calls when ElleKit is loaded (and compare with adding them to `lhook.deny` temporarily only in Phase 2 after confirmation). |
| **3** | **`Music.app` / `MediaPlaybackCore` / `SpeedAds2k26.dylib` / `MEMixerChannel` param 14** | `TweakInject/SpeedAds2k26.plist` filters `com.apple.UIKit` (injects into `Music.app`); `SpeedAds2k26.dylib.roothidepatch` was updated at `Dec 19 22:27` (matching `com.apple.mobileipod.plist` mtime). `audiomxd` also logged `2x` `MEMixerChannel.cpp GetParameters unimplemented for param 14` in `proactive-audit-r7` (`#20`), absent during both ALAC probes. | Check whether `Music.app` logs `MPC` / `AVPlayer` / `MEMixerChannel` / `SpeedAds2k26` errors during the live repro capture. |

*(Also verify `AudioQuality` preference note: `MusicHighBandwidthResolution` is currently `'256'`, so ensure the repro explicitly enables Lossless / Hi-Res Lossless for streaming or tests a downloaded Lossless track.)*

---

## 4. Conditional Phase 2 Plan (Do NOT Edit Until Live Repro Confirms Exact Failure)

1. **Immediate next step (1-minute operator test):** Run `idevicesyslog` on the host while opening Apple Music, setting Wi-Fi Streaming (or Download) to **Lossless** (24-bit/48 kHz) and **Hi-Res Lossless** (24-bit/192 kHz), and pressing Play.
2. **Branching fix at the owning layer:**
   - **If `AudioConverter*Service` / `lskdd` / `fairplaydeviceidentityd` / `adid` / `absd` fails due to ElleKit injection:** add the confirmed affected executables to `kDefaultDeny` (or `kHardDeny` if unconditional, matching `proactive-audit-r7`'s `GSSCred` pattern) in `device/launchdhook/lhook.c` + regression tests in `Tests/lhook-*-tests.py`.
   - **If `FairPlayIOKitUserClient` selector/struct ABI drifted between `22H390` and `24B156`:** disassemble the exact failing selector in `kc22` vs `kc24` `com.apple.driver.FairPlayIOKit` and implement a narrow, fail-closed compatibility shim in `device/hybrid27fix/l8hybrid27.c` (or semantic kernel resolver if kernel-owned) + negative/pass-through tests.
   - **If `EnhancedAudioSharedKeys` (`ic-key-*.dat`) is stale or incompatible across the `22H390 -> 24B156` upgrade** (no ABI error): verify `lskdd`/`itunescloudd` key-fetch path and document the clean re-fetch / migration guard without bypassing FairPlay.
   - **If `Music.app` / `MediaToolbox` / `MEMixerChannel` fails at a different call:** trace that exact frame in the repro syslog and target its owning layer.

---

## 5. Verification Boundary

- **Verified live on `d331pap`:** `VirtualAudio` Round 6 hash & DSP chains (`d33_speaker_general`, `d33_actuator_general`), `Speaker`/`Codec` `ioreg` formats, `AudioFormat` ALAC decoder presence, `ExtAudioFile` / `AVAudioFile` / `AVAudioPlayer` / `AVPlayer` / `AVAudioEngine` for local `.m4a` ALAC (`44.1/16`, `48/24`, `96/24`, `192/24`), HTTP HLS `fMP4` ALAC (`48/24`, `96/24`, `192/24`) through `mediaplaybackd` + `AudioConverterService`, `AudioConverterService` ElleKit injection, `com.apple.mobileipod.plist` audio quality settings, and `EnhancedAudioSharedKeys` / `IC-Info.*` mtimes.
- **Unverified (cannot prove without live UI repro):** Actual encrypted FairPlay Streaming Apple Music Lossless playback (both 24-bit/48 kHz and Hi-Res 24-bit/192 kHz, streaming and downloaded), `AVContentKeySession` / `lskdd` / `EnhancedAudioSharedKeys` runtime behavior, Bluetooth/AirPlay/USB DAC lossless output, and `SpeedAds2k26.dylib` interaction inside `Music.app`.

---

## 6. Phase 2 Targeted Binary Diff: `FairPlayIOKit` (`22H390` vs `24B156`), `lskdd`, & `kHardDeny` Safety Audit

### 6.1 `com.apple.driver.FairPlayIOKit` (`FairPlayIOKitUserClient`) — **ZERO Outer ABI Drift**

Direct binary comparison of `com.apple.driver.FairPlayIOKit` in `22H390` (`kernelcache.release.iphone11.bin`: `__TEXT` `0x4bc30`, `__TEXT_EXEC` `0x1cd144`, `__DATA` `0x73d0` / file `0x4000`, `__DATA_CONST` `0x16088`) vs `24B156` (`kc24.bin`: `__TEXT` `0x44550`, `__TEXT_EXEC` `0x23b780`, `__DATA` `0xed58` / file `0x4000`, `__DATA_CONST` `0x17920`):

- **Selector count & dispatch mask (`getTargetAndMethodForIndex`):**
  - Both check `(selector - 1) <= 0x27` (**40 selectors, `0..39`**) against the **exact same 64-bit active-selector bitmask `0x87_e27e_8021`** (`22H390` `0xfffffff0096afda4..0xfffffff0096afdd4`, `24B156` `0xfffffff009503358..0xfffffff00950339c`).
  - Only cosmetic table difference: the 23 unused selector slots point to stub `entry 0` in `22H390` and `NULL` in `24B156`; both are unreachable behind bitmask `0x87_e27e_8021`.
- **All 21 `IOExternalMethod` entries (`0..20`, stride `0x30`) match 100% in `flags`, `count0`, and `count1`:**
  - `22H390` `@ 0xfffffff007cec990` vs `24B156` `@ 0xfffffff007f7bc20` (selector array `@ 0xfffffff007cecd80` vs `@ 0xfffffff007f7c010`).
  - All **16 active selectors** map to identical entries: `5->1 (0x20/0x20)`, `15->2 (0x260/0x260)`, `17->3 (0xc18/0xc18)`, `18->18 (0xc10/0xc10)`, `19->4 (0x20/0x20)`, `20->5 (0x228/0x228)`, `21->6 (0x0/0x4)`, `22->7 (0x0/0x4)`, `25->19 (0x10/0x10)`, `29->8 (0x404/0x404)`, `30->10 (var 0xffffffff/0xffffffff)`, `31->11 (0x7c/0x10)`, `32->9 (0x804/0x804)`, `33->12 (0x7d8/0x7d8)`, `34->13 (0x8c/0x8c)`, `39->20 (0x20/0x20)` (plus inactive `0->0 (0x0/0x4)` and unused `14->0x30, 15->0x40, 16->0x40, 17->0x48` — all identical).
- **Forwarding stubs, inline handlers, and entitlements match 100%:**
  - All **15 forwarding stubs** (`entries 1..3, 8..18` + `entry 0`) dispatch to the **exact same vtable offsets and PAC diversifiers** (`0x5d0/0xdd73`, `0x5d8/0x975d`, `0x5e0/0x6d5c`, `0x5e8/0x6188`, `0x618/0xc7a4`, `0x620/0x2d4d`, `0x628/0x4198`, `0x630/0x4d23`, `0x638/0x7522`, `0x640/0x68af`, `0x5f0/0x663a`, `0x600/0x7cc5`, `0x608/0xc8b4`, `0x5f8/0xf031`, `0x610/0xb3fc`).
  - Inline handlers `e4` (`sel 19`, slot `0x560`/`0x1b82`), `e5` (`sel 20`, slot `0x578`/`0xca4f`, `0x200` max len @ `+0x220`), `e6` (`sel 21`, slot `0x580`/`0xc54a`), `e7` (`sel 22`, slot `0x588`/`0xb3ee`), `e19` (`sel 25` `ucSendFPMessage`, slot `0x6e0`/`0x3499`, offsets `+0x00`/`+0x08`), and `e20` (`sel 39`, slot `0x6e8`, error `-0xa42c`) match in struct offsets and bounds checks.
  - Entitlement strings in both kexts are identical: `com.apple.private.FairPlayIOKitUserClient.access`, `com.apple.private.FairPlayIOKitUserClient.Virtual.access`, and `com.apple.private.ProvInfoIOKitUserClient.access`.
  - No second `IOExternalMethod` table exists in either `__DATA_CONST`.
- **Remaining obfuscation boundary:** `FairPlayIOKit` (`__TEXT_EXEC` `+452 KB`, `__DATA` `+31 KB` virtual) and the 4 daemons (`lskdd`, `fairplaydeviceidentityd`, `adid`, `absd`) wrap `_IOConnectCallStructMethod` behind obfuscated indirect `auth-bind` pointers in `__DATA_CONST,__const` (zero direct `__auth_stubs` or `adrp+add` refs to those slots). Thus, **outer `IOUserClient` ABI drift is ruled out**, while any inner obfuscated whitebox message/version change (e.g., `sel 30` variable-size payload or `LSKDSecureTime` — string present in `22H390`, absent as plaintext in `24B156`) **cannot be ruled out statically** without a live Music Lossless repro syslog. `TAvpFairPlayUserClient` string exists in both kexts (AVP/unrelated to software ALAC; not parsed further).

### 6.2 `lskdd` / `EnhancedAudioSharedKeys` & `kHardDeny` Regression Audit

- Pulled `24B156` `lskdd` (`22,095,264` B), `fairplaydeviceidentityd` (`6,608,272` B), `adid` (`3,001,648` B), `absd` (`2,784,640` B), and `AudioConverterService` (`53,824` B) read-only for static inspection (deleted `/tmp/r7_fp_chk` immediately after):
  - **`EnhancedAudioSharedKeys`:** Zero occurrences of `"EnhancedAudio"` or `"ic-key"` in `lskdd` (nor in `fairplaydeviceidentityd`, `adid`, `absd`, or `AudioConverterService`). Key-file management for `/var/mobile/Media/EnhancedAudioSharedKeys/ic-key-*.dat` (`Dec 17 21:25`, pre-hybrid27) resides in userland (`iTunesCloud` / `MediaPlaybackCore` / `MediaToolbox`), not `lskdd`.
  - **`kHardDeny` safety (for `@proactive-audit-r7`):** Zero references to `jetsam_properties_product_type`, `hw.mempath`, `ave.videoencoder`, or `AppleKeyStore` in any of the 5 binaries — adding `lskdd`, `fairplaydeviceidentityd`, `adid`, `absd`, and `AudioConverterService` to `kHardDeny` in `device/launchdhook/lhook.c` will **not** drop any `l8hybrid27.dylib` interposer they require.
  - **Follow-up note:** `AudioConverterHighCapacityService` (under `AudioToolbox.framework/XPCServices/`) carries the exact same `FairPlayIOKitUserClient.access`, `scodec-user-client.access`, `fairplay-client`, `lskdd-client`, and `hardened-process` entitlements as `AudioConverterService`. If a post-reboot live Apple Music Lossless repro spawns `AudioConverterHighCapacityService` (or `AudioConverterHardenedService`), consider adding them to `kHardDeny` too.

### 6.3 Conclusion

No `FairPlayIOKitUserClient` `IOExternalMethod` resolver is justified (outer ABI is 100% identical across all 40 selectors and 21 entries). **After `@proactive-audit-r7`'s `kHardDeny` patch lands and boots**, re-test Apple Music Lossless (setting Wi-Fi Streaming to Lossless / Hi-Res Lossless, since `MusicHighBandwidthResolution` is currently `'256'`, or testing a downloaded Lossless track) with `idevicesyslog` attached; that single test cleanly discriminates between: (1) resolved by `kHardDeny`, (2) stale `EnhancedAudioSharedKeys` (`ic-key-*.dat`), (3) inner `FairPlayIOKit` whitebox/LSKD opcode drift, or (4) a `Music.app`/`MediaPlaybackCore`/`SpeedAds2k26` error.

