# Hybrid iOS 27 Round 7 — Master Gap Inventory (Post-Round 6 Audit)

- **Date:** 2026-12-19
- **Auditor:** `round6-gaps` (read-only codebase & research audit; zero code modified, zero device mutations)
- **Repository `HEAD`:** `96fc7e0b50eeece4afe641390933b6ff4db97234` (`96fc7e0`)
- **Commits audited against current source:** `d990e9c..96fc7e0` (specifically covering the requested `fca7eea..96fc7e0` window plus the five immediately preceding Round 6 code commits `d990e9c`, `7f0fe14`, `1631b79`, `2a56918`, and `dd06c11` — all dated 2026-12-19, directly implementing Round 6 fixes)
- **Primary sources read:** All 13 reports in `docs/research/2026-12-19-hybrid27-round6-*.md`, `docs/BACKLOG.md`, `git log` / `git show` for `d990e9c..96fc7e0`, and direct inspection of current Swift, C/ObjC, Python, shell, and test files.

> **Evidence boundary:** The 13 Round 6 live-device reports were captured against the Round 5 `1,339`-record `boot-hybrid-sep` boot (`2026-12-19 17:35:12`). Except for the `su`/root-password sync (live-verified in `su-pam.md` §Phase 2), fixes in `d990e9c..96fc7e0` are **not yet deployed or proven on live hardware**. In `HEAD`, `boot-hybrid-sep` resolves to **`2,051` records** (per `Tests/Liter8CoreTests/Resolvers/ReleaseFixtureTests.swift:607`).

---

## Status Legend

| Status | Meaning |
| --- | --- |
| **FIXED** | Verified fixed in current `HEAD` source code **and** either live-verified on hardware or strictly host-side/test-only with no open sub-defect. |
| **UNVERIFIED** | Fix is **implemented in `HEAD` source code** (host/unit/fixture-tested where noted), **pending rebuild/deploy and live-device verification** — OR an open hypothesis lacking discriminating evidence. The `Source` column distinguishes `In HEAD` vs `Needs triage`. |
| **PARTIAL** | Real progress exists in `HEAD`, **but** a concrete sub-bug, stale artifact, integration gap, or incomplete coverage remains. |
| **UNFIXED** | No fix exists in `HEAD` source code (confirmed by direct inspection). |
| **BENIGN / WONTFIX** | Proven non-bug or intentional stock behavior by Round 6 primary evidence. |

---

## 1. Executive Summary

### 1.1 High-Level Counts Across Round 6 Reports (Excluding Already-Fixed Round 5 Items)

| Subsystem | FIXED | UNVERIFIED (fix in HEAD) | PARTIAL | UNFIXED | UNVERIFIED (needs triage) | BENIGN / WONTFIX |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1. Kernel / Graphics / IOSurface / IOMFB / IOGPU / RenderBox | 0 | 2 | 0 | 3 | 1 | 0 |
| 2. Audio (`VirtualAudio`, `audiomxd`) | 0 | 1 | 1 | 0 | 2 | 1 |
| 3. Haptics & Vibration | 0 | 1 | 1 | 0 | 0 | 1 |
| 4. Camera, ISP, Video Encoding & Screen Recording | 0 | 2 | 1 | 0 | 3 | 0 |
| 5. ANE / Espresso / ARKit / ML | 0 | 0 | 0 | 2 | 0 | 0 |
| 6. Power, Battery & Thermal | 0 | 1 | 0 | 1 | 0 | 0 |
| 7. Passcode, CoreAuth & Keychain/SEP | 0 | 1 | 2 | 0 | 2 | 0 |
| 8. RootHide Isolation, Launchd Injection & Hygiene | 0 | 6 | 3 | 1 | 1 | 0 |
| 9. Bootstrap, `su`/PAM, `l8roothide` & CLI Tooling | 3 | 1 | 0 | 3 | 0 | 0 |
| 10. Location, Maps, Weather, Find My, `chronod`, `gpsd` | 0 | 1 | 0 | 0 | 2 | 2 |
| 11. Pointer-Tag Corruption, Cellular, IPC & System Audit | 0 | 0 | 0 | 6 | 3 | 2 |
| 12. Preboot Cryptex, Integration & Host Staging Drift | 2 | 1 | 3 | 0 | 0 | 0 |
| **Total** | **5** | **17** | **11** | **16** | **14** | **6** |

*(Notes: Shared root causes — e.g. `IOSurfaceShared` `map_shared_pair` hitting Games, Photos, Preferences, `mediaanalysisd`, `videocodecd`, `PosterBoard`, Weather, and `MapKit.SnapshotService`; `AppleAVE2UserClient` hitting Screen Recording and Camera; `ActuatorSettingsFactory` hitting Audio and Haptics — are counted once under their owning subsystem and cross-referenced elsewhere.)*

### 1.2 Top Cross-Cutting Gaps Discovered in This Audit (Not Covered by Any Single Round 6 Report)

1. **Stale host-staged binaries in `device/payload-roothide/` (PARTIAL, P1):** Local gitignored staging tree `device/payload-roothide/` holds **pre-Round-6 builds** for 4 files while newer builds exist under `device/*/`:

   | File | Source build (`device/*/`) | Staged (`device/payload-roothide/`) | Match? |
   | --- | --- | --- | --- |
   | `l8hybrid27.dylib` | `device/hybrid27fix/l8hybrid27.dylib` (`167,984` B, `Dec 19 19:04`, `85d262ff...`) | `167,392` B, `Dec 18 16:29`, `ea547f06...` | **STALE** |
   | `lhook.dylib` | `device/launchdhook/lhook.dylib` (`270,976` B, `Dec 19 18:45`, `e02706b6...`) | `270,848` B, `Dec 19 07:20`, `a530ed78...` | **STALE** |
   | `l8files.dylib` | `device/filesfix/l8files.dylib` (`243,808` B, `Dec 19 18:42`, `50a7aa57...`) | `243,616` B, `Dec 19 07:20`, `3d2649f0...` | **STALE** |
   | `l8files.plist` | `device/filesfix/l8files.plist` (5 broad framework IDs removed) | `1,552` B, `Dec 19 07:20` (still has all 5 broad IDs!) | **STALE** |
   | `l8roothide` | `device/roothide/l8roothide` (`203,600` B, `Dec 19 18:42`, `9630ded5...`) | absent (fallback works in `sshrd_hybrid_transplant.sh:821` and `sshrd_provision.sh:2294`) | Missing in dir (OK via fallback) |
   | `l8localauth.dylib` | `device/localauthfix/l8localauth.dylib` (`411,616` B, `Dec 19 18:42`, `4a4af884...`) | `411,616` B, `Dec 19 18:42`, `4a4af884...` | Current |
   | `systemhook.dylib` | `device/launchdhook/systemhook.dylib` (`133,216` B, `Dec 19 18:45`, `23cd8edf...`) | `133,216` B, `Dec 19 18:45`, `23cd8edf...` | Current |

   - **Impact:** Running `device/sshrd_provision.sh:843` deploys the **stale `Dec 18` `l8hybrid27.dylib`** (missing Round 5/6 changes), stale `lhook.dylib` (missing `kIcons`, `xpcproxy` `kSelf`, `is_user_container_app`, `0600` log), stale `l8files.dylib` (missing `com.apple.*` check), and stale `l8files.plist` (still injecting third-party apps). Passing `--runtime-dir device/payload-roothide` to `fw hybrid-provision` also briefly writes stale `payload-roothide/l8hybrid27.dylib` at `device/sshrd_hybrid_transplant.sh:816` before `--dylib device/hybrid27fix/l8hybrid27.dylib` overwrites it at line `1517`.
   - Note: `device/payload/` contains only `apps50.tar.gz`, `apps50.build`, and `.work/` (no rootless prebuilt dylibs staged locally).

2. **`l8_dlopen` (`device/hybrid27fix/l8hybrid27.c:955-1005`) contract & DSC stub risk (UNVERIFIED, P0):**
   - `haptics.md` §1.1 proved `24B156` DSC-to-DSC calls can use direct read-only `__TEXT_STUBS` (`adrp+add+br`) that bypass `DYLD_INTERPOSE`. No report or commit verified that `24B156` `VideoToolbox` invokes `dlopen("/System/Library/VideoCodecs/ave.videoencoder", ...)` via a patchable GOT slot rather than a direct DSC branch island.
   - `screen-recording.md` §4.3 recommended interposing **both** `dlopen` and `dlsym` (synthesizing `"AVEEncoderRegister"`). Current `l8hybrid27.c:1108-1114` interposes **`dlopen` only** and calls `H264H9EncoderRegister()` / `H9EncoderRegister()` directly inside `l8_dlopen()` (unchecked `void (*)(void)` return type, while holding `g_ave_reg_lock`). If `24B156` `VideoToolbox` subsequently calls `dlsym(h, "AVEEncoderRegister")`, `22H390` `AppleVideoEncoder` does not export it.
   - `device/hybrid27fix/README.md:103-105` explicitly marks `videocodecd` loading `l8hybrid27.dylib` + `22H390` `AppleVideoEncoder.bundle` under `hardened-process` entitlements as **unverified on device**.

3. **`AppleMCTF.bundle` load path unverified (UNVERIFIED, P1):**
   - `scripts/hybrid_rootfs.py:72-75` stages unmodified `22H390` `AppleMCTF.bundle` into `donor-overlay/System/Library/Video/Plug-Ins/AppleMCTF.bundle`, but `l8hybrid27.c` has zero `AppleMCTF` redirect. Whether `24B156` loads `AppleMCTF.bundle` from disk vs a virtual DSC image, and whether `dlopen` + `CMClassImplementations` vtable parity hold on `24B156`, remains unverified.

4. **Non-atomic `l8hybrid27.dylib` install & `l8localauth` arming without version check (PARTIAL, P2):**
   - `device/sshrd_hybrid_transplant.sh:1517` writes `/mnt1/usr/lib/l8hybrid27.dylib` directly via `scp_put` (unlike `apply_runtime_overlay()` at lines `989-998`, which stages `.liter8-new`, checks SHA-256, and atomically `mv -f`).
   - `device/sshrd_hybrid_transplant.sh:1544,1548` auto-arms `.liter8-localauth` whenever `l8localauth.dylib` exists and `com.liter8.passcode.db` is absent — if `fw hybrid-provision` runs **without** `--runtime-dir` on an older device carrying the `Dec 18` `l8localauth.dylib` (`b8bb641b...`), it would arm the pre-iOS-27 build. (On the current live XS Max, `com.liter8.passcode.db` exists so it stays disarmed.)

5. **Whole-pipeline deployment gap:** None of `d990e9c..96fc7e0` (other than `su` password sync in `su-pam.md` §Phase 2) is running on the live phone yet; verifying Round 6 requires rebuilding `boot-hybrid-sep` (`2,051` records), re-running `hybrid_rootfs.py prepare-bundle --board-assets D331p` (including VirtualAudio 9-factory, `DisparityV3`/`UB`, `AppleVideoEncoder`/`AppleMCTF`), refreshing `device/payload-roothide/`, running `fw hybrid-provision --runtime-dir ...` + `finalize.sh`, and rebooting.

---

## 2. Subsystem-by-Subsystem Master Inventory

### Subsystem 1 — Kernel, Graphics, Compositor, `IOSurface`, `IOMFB`, `IOGPU`, `RenderBox`

| ID | Sev | Issue & Root Cause | Round 6 Source(s) | Commit / Current Code Reference | Status | Notes / Verification Needed |
| --- | --- | --- | --- | --- | --- | --- |
| K-1 | **P0** | **`IOSurfaceShared` `map_shared_pair` stride `0xb8` vs `0xd0`:** Round 5 updated `alloc_shared_pair` (`fo 0x2cea680`) to `0xd0` but missed `map_shared_pair` (`fo 0x2cf4a90`: `mov w5, #0xb8`), shifting `IOSurfaceClient->shared` by `-0x18 * slotIndex`. Corrupts `isTiled` (`+0x14` → ~10–12.5% `nil` Metal textures), `allowsPixelSizeCasting` (`+0x2c` → `IOGPUMetalTexture.cold.4` aborts in Games, Photos, Preferences, `mediaanalysisd`, `videocodecd`), `bulkAttachments` (JPEG green padding), and `PosterBoard` / `Weather` / `MapKit.SnapshotService` crashes. | `games-app.md`, `thumbnails-iosurface.md`, `maps-weather-findmy.md`, `camera-isp-video.md`, `system-audit.md` #1/#3 | `d990e9c`; `Sources/Liter8Core/Resolvers/Kernel/KernelHybridIOSurfaceSharedResolver.swift:79,105,147,377` (`kernel.hybrid-iosurface-shared.map-slot-size`, `0x5280_1A05`); `ReleaseFixtureTests.swift:607,622` (`2051` records) | **UNVERIFIED** *(fix in HEAD)* | Rebuild `boot-hybrid-sep` & reboot; run `verify_slot_stride` (`delta == 0xd0`, `allows == 1`, `ycbcr == 7`), `420f->2vuy`, `r6_nil_tex_probe2` (`nNil=0`), JPEG `grn=0`, and re-test Games, Photos, Preferences avatar, `mediaanalysisd`, `videocodecd`, `PosterBoard`, Weather, `SnapshotService`, Preview. |
| K-2 | **P0** | **Missing `IOSurfaceTransaction` & `IOSurfaceSignalEvent` kernel ABI (`trap[10..12]`, `sel[57..59]`):** `22H390` `com.apple.iokit.IOSurface` lacks `24B156` fence/event entry points used unconditionally by `QuartzCore` (`CA::CASharedEvent`, `CAMetalDrawable`, `CA::OGL::MetalContext`), causing `580/15s` `IOSurfaceQueryTransactionList` faults, continuous Recents drag flicker, and app-launch glitches. | `ui-compositor.md`, `camera-isp-video.md`, `maps-weather-findmy.md` | `d990e9c`, `1631b79`; `Sources/Liter8Core/Resolvers/Kernel/KernelHybridIOSurfaceTransactionResolver.swift:51-270` wired into `KernelPlanResolvers.swift:200` and `Support.swift:68` | **UNVERIFIED** *(fix in HEAD)* | Rebuild `boot-hybrid-sep` & reboot; verify `trap[10..12]` / `sel[58]` round-trip, `IOSurface::free` cleanup, `0` `IOSurfaceQueryTransactionList` faults during active UI drag, and Recents/launch flicker gone. |
| K-3 | **P1** | **`KernelHybridIOMFBResolver` zeroes `SwapEnd` bytes `[0x352..0x513]` except `0x3f0` and `0x50c..0x50f`:** `24B156` `_kern_SwapSetBrightness` / `DisplayEdr` / `AmbientLux` / `Blit` / `SwapSetParams` / `SwapSetLayer` bit 8 write into `[0x353..0x456]`. `swap_submit` on `22H390` reads only `{0x336..0x338, 0x34d..0x34f, 0x351, 0x50c}`, so Recents flicker is not caused by this, but brightness/EDR/blit parity is incomplete. | `ui-compositor.md` §3.1 | No change in `d990e9c..96fc7e0` | **UNFIXED** | Audit brightness/EDR/blit parity after K-1 + K-2 land. |
| K-4 | **P2** | **`QuartzCore.framework/default.metallib` lacks A12 (`g11p`) precompiled slice:** Ships `air64_v29` + `g12p` only; `default.pipelinelib/` empty on device (causes `39/39` AIR JIT compiles at boot, latency/fault noise). | `ui-compositor.md` Executive Summary P2 | No change in `d990e9c..96fc7e0` | **UNFIXED** | Optional P2 follow-up if shader compile stalls persist post K-1/K-2. |
| K-5 | **P2** | **`WidgetRenderer_Default` RenderBox `184.56 s` pipeline build & background GPU faults:** `3x` `kIOGPUCommandBufferCallbackErrorBackgroundExecutionNotPermitted`, `3x <Fault>` `command buffer error: 124, 2, 7`. Likely tied to missing `default.pipelinelib/` caching or `AGXMetalA12` shader compile time. | `system-audit.md` #11 | No change in `d990e9c..96fc7e0` | **UNFIXED** | Re-check after K-1 + K-2 land; inspect RenderBox pipeline cache persistence. |
| K-6 | **P2** | **`iconservicesagent` `EXC_GUARD` `os_fault` (5x):** `"Flattened representation is seemingly a fully transparent image"` (`com.apple.IconsCache` missing). | `system-audit.md` #8 | No change in `d990e9c..96fc7e0` | **UNVERIFIED** *(needs triage post K-1)* | Re-test after K-1 (`map_shared_pair` skew) lands. |

*(Also tracked in `ui-compositor.md` §3.2: `IOGPUDeviceUserClient` `s_submit_command_buffers` `outStatus` zeroing is benign for normal submits. Also tracked in `thumbnails-iosurface.md` §3.3: Photos 8,858-item black thumbnails and `Preview.app` blank image view have no separate confirmed defect yet and must be re-tested after K-1. `games-app.md` §4.3 noted transient `-6684` on `RGhA`/`L008`/`L016` once before passing `5/5` — re-check post K-1.)*

---

### Subsystem 2 — Audio (`VirtualAudio`, `audiomxd`, Voice Memos)

| ID | Sev | Issue & Root Cause | Round 6 Source(s) | Commit / Current Code Reference | Status | Notes / Verification Needed |
| --- | --- | --- | --- | --- | --- | --- |
| A-1 | **P0** | **`24B156` `VirtualAudio` deleted A12 `ProductID = 24, 25` (`d32`/`d33`) from all 9 product-configuration factories:** Forced `ProductHasFeature=0`, `getDSPGraphMode=3` (telemetry assert), unknown `SpeakerDatabase` (`0x78413c=1`, defeating Round 5 `0x31ea3c` trampoline), unknown `PlatformAttributes`, unknown `RoutingHandlers`, unknown `RoutingDatabase`, unknown `TransducerDatabase` (4-mic DB still exists at `p=26`), cleared bits `24,25` in `ActuatorSettingsFactory` (`0x7c000000`), and unknown `DeviceSettingsFactory` mic policy. Breaks Playback (`VAD - NULL Output`), System Sounds, `PlayAndRecord` (`nort` / `-10851`), Voice Memos, Camera audio (`IMG_0008.MOV` 274× 6B silence), and actuator tuning. | `audio.md`, `screen-recording.md`, `camera-isp-video.md`, `haptics.md` | `2a56918`, `f8a216b`; `scripts/hybrid_virtualaudio_fix.py:82,113,1547-1890` (all 9 factories + 4-word `buildRDB_d42` dynamic `getBoardPrefix` cave + Round 5 trampoline); `scripts/hybrid_rootfs.py:77,2784-2796,3044-3069` (auto-runs in `prepare-bundle`, verified in `verify_bundle`) | **UNVERIFIED** *(fix in HEAD)* | Re-run `hybrid_rootfs.py prepare-bundle`, deploy patched `VirtualAudio` (old Round 5 `c07ad28d...` is still on device), restart `audiomxd`/reboot. Verify bottom+top speaker output, `PlayAndRecord` (`inputNumberOfChannels > 0`, no `-10851`), Voice Memos, Camera audio, `d33_actuator_general.austrip`, and disappearance of `AggregateDevice_CommonBase:2657` / `nort` / `VirtualAudio_PlugIn:3776` / `AQMEIO_HAL:1603`. |
| A-2 | **P3** | **Dead `include_virtualaudio_fix` parameter in `build_donor_overlay_manifest()`:** `scripts/hybrid_rootfs.py:1836` accepts `include_virtualaudio_fix`, never uses it, and `prepare_hybrid_bundle()` (`lines 2750-2759`) does not pass it through (patching runs only in `prepare-bundle`, not standalone `donor-overlay`). | This audit | `scripts/hybrid_rootfs.py:1836,2750-2796` | **PARTIAL** | Either remove unused parameter from `build_donor_overlay_manifest()` or wire check-only reporting there; update docs if `donor-overlay` intentionally excludes it. |
| A-3 | **P2** | **VoiceProcessing `VPV7` (`D331p`) vs `VPV8` (`24B156` `D431`):** Phone/FaceTime/VoIP `VoiceProcessingIO` (`vpio`) compatibility untested. | `audio.md` §5.2 item 4 | — | **UNVERIFIED** *(post A-1)* | Test VoIP/FaceTime mic+speaker after A-1 deploys. |
| A-4 | **P2** | **Bluetooth / AirPlay / CarPlay audio routes:** Untested post A-1. | `audio.md` §5.2 item 5 | — | **UNVERIFIED** *(post A-1)* | Hardware test after A-1 deploys. |
| A-5 | **Info** | **`Device_HAL_Common.mm:1011` clock domain `0` / `AggregateDeviceUtilities:400` / `Malformed MDESupportedProtocols` / `AQMEIO_HAL:1603`:** `1603` is a downstream symptom of A-1; others are benign/intentional legacy paths. | `audio.md` §2.3, `screen-recording.md` §1 | — | **BENIGN / WONTFIX** | Re-confirm `AQMEIO_HAL:1603` and `VirtualAudio_PlugIn:3776` clear after A-1. |

---

### Subsystem 3 — Haptics & Vibration

| ID | Sev | Issue & Root Cause | Round 6 Source(s) | Commit / Current Code Reference | Status | Notes / Verification Needed |
| --- | --- | --- | --- | --- | --- | --- |
| H-1 | **P0** | **`AHSFirmwareReadyNotifier` missing on `22H390` `AppleHapticsSupportCallan` + `DYLD_INTERPOSE(IOServiceMatching)` unreachable from `AudioToolbox` DSC `__TEXT_STUBS`:** CoreHaptics timed out (`4099`) and legacy vibrate failed (`SSServerImp:1250 error 560559212` `'!idl'`), leaving `com.apple.audio.hapticd` at `active = 0`. Note: `ActuatorSettingsFactory` (A-1 factory #8) also blocked `d33_actuator_general.austrip`. | `haptics.md`, `audio.md` | `7f0fe14`, `1631b79`, `dd06c11`; `Sources/Liter8Core/Resolvers/Kernel/KernelHybridHapticsResolver.swift:46-650` wired in `KernelPlanResolvers.swift:202` & `Support.swift:71` (`AHSTemperatureReporter -> AHSFirmwareReadyNotifier -> IOHIDEventService`); `IOServiceMatching` removed from `device/hybrid27fix/l8hybrid27.c:1108-1114` | **UNVERIFIED** *(fix in HEAD)* | Rebuild `boot-hybrid-sep` + deploy A-1 (`VirtualAudio`) & updated `l8hybrid27.dylib`; reboot and verify `ioreg -r -c AHSFirmwareReadyNotifier`, `hapticd` `active = 1`, `CHHapticEngine` init/pulse, `AudioServicesPlaySystemSound(4095)`, and UI haptics (watch `HapticsVADRoutedToActuator` / `'pact'`). |
| H-2 | **P2** | **Residual unreachable `IOMFB`/`AKS` `DYLD_INTERPOSE` hooks in `l8hybrid27.c`:** `haptics.md` §1.1/§2.5 proved `IOMobileFramebuffer::_kern_SwapEnd` (`bl 0x2301199f0`) and `AppleKeyStore::__aks_unlock_bag` (`bl 0x2480e3af0`) use direct read-only DSC `__TEXT_STUBS` (`adrp+add+br`), so `l8_IOConnectCall*` hooks in `device/hybrid27fix/l8hybrid27.c:753-953` cannot intercept DSC callers (kernel resolvers do the real work). | `haptics.md` §1.1, §2.5 | `device/hybrid27fix/l8hybrid27.c:116-131,753-953,1110-1112` | **PARTIAL** *(cleanup pending)* | Harmless for DSC callers (still serves non-DSC/dlsym callers); evaluate removing to shrink interposer surface and hot-path overhead. |
| H-3 | **Info** | **`AHSPowerInterface` absent on `22H390` / `CurrentPower1s` nullable:** `AudioToolbox` cleanly falls back to `VADPowerBudgetServer`. | `haptics.md` §3.2 | — | **BENIGN / WONTFIX** | Confirm fallback notice only during live H-1 test. |

---

### Subsystem 4 — Camera, ISP, Video Encoding & Screen Recording

| ID | Sev | Issue & Root Cause | Round 6 Source(s) | Commit / Current Code Reference | Status | Notes / Verification Needed |
| --- | --- | --- | --- | --- | --- | --- |
| C-1 | **P0** | **`AppleAVE2UserClient` kernel↔userland ABI break (`sel=1/4/5`):** `24B156` `ave.videoencoder` and `AppleMCTF.bundle` send `(0x768, 0x12c10, 0x12c20)` vs `22H390` `(0x6e0, 0x2dff0, 0x2dff0)`. Fails `AVE_UC_Open:177` with `0xe00002c2` → `-12902` → `replayd` `-5825` (`RPRecordingErrorFailedAssetWriterInWrongState`), Camera HEVC `AVAssetWriter` frame-1 fail (`size=0`), and silent H.264 SW fallback. **Important gap:** `l8hybrid27.c` interposes `dlopen` only (NOT `dlsym` for `"AVEEncoderRegister"`), and neither DSC `__TEXT_STUBS` bypass nor `videocodecd` `hardened-process` sandbox/AMFI loading of `AppleVideoEncoder.bundle` is verified! | `screen-recording.md`, `camera-isp-video.md` | `dd06c11`; `scripts/hybrid_rootfs.py:71-75,1720-1820` (stages full `22H390` `AppleVideoEncoder.bundle` & `AppleMCTF.bundle`); `device/hybrid27fix/l8hybrid27.c:955-1005,1113`; `device/hybrid27fix/build.sh:80` | **PARTIAL** *(code in HEAD; `dlsym`/DSC-stub/`AVEEncoderRegister` unverified)* | Disassemble `24B156` `VideoToolbox` caller of `ave.videoencoder` (verify GOT vs `__TEXT_STUBS` and whether `AVEEncoderRegister` is looked up via `dlsym`). Rebuild bundle + deploy `l8hybrid27.dylib`, restart `videocodecd`, run `avw_probe` (expect `UsingHW=1`, HEVC `status=2`, zero `AVE_UC_Open` errors) and Control Center screen recording (mic off + mic on). |
| C-2 | **P1** | **Incomplete `DisparityV3.bundle` and `UB.bundle` donor bundles:** `24B156` removed both, yet `CMCapture`/`AppleCVAPhoto` still reference them; Round 5 staged only `g11p/` without `Info.plist`, `default.metallib`, or `_CodeSignature/`. | `camera-isp-video.md` §5 | `dd06c11`; `scripts/hybrid_board_assets.py:51-68,93-100`; `Tests/test_hybrid_board_assets.py:101-120` | **UNVERIFIED** *(fix in HEAD)* | Re-run `prepare-bundle --board-assets D331p` and deploy overlay; verify both bundles contain `Info.plist`, `default.metallib`, `_CodeSignature/`, and `g11p/` on device, and re-test Portrait/filters. |
| C-3 | **P1** | **`AppleMCTF.bundle` load path & `CMClassImplementations` parity unverified:** `scripts/hybrid_rootfs.py:72-75` stages `22H390` `AppleMCTF.bundle` to disk, but `l8hybrid27.c` has no redirect for it and `24B156` load path (disk vs DSC) + `dlopen` symbol resolution were never checked. | `camera-isp-video.md` §3.2, §7.2 | `scripts/hybrid_rootfs.py:72-75,1720-1820` | **UNVERIFIED** *(staged in HEAD; runtime load path unchecked)* | Confirm whether `24B156` loads `AppleMCTF.bundle` from disk or DSC, verify 0 missing symbols, and test Camera video noise reduction/recording. |
| C-4 | **P1** | **Camera rear 1x → 2x lens switching (locked during Round 6 probe):** `Back Dual Camera` discovered cleanly, `synchronizedStreamsSwitchOverParameters` matches `D431`, but `camprobe2 cap` hit `-16403` (locked). Candidate deltas: C-2, K-1, K-2, `BWPreviewStitcherNodeCoreImageArchive` lacking `D331p`, absent `synchronizedStreamsBaseZoomFactorOverrides`, `MG[DeviceSupportsDualCamera] = null`. | `camera-isp-video.md` §6 | No speculative patch | **UNVERIFIED** *(needs unlocked live test post K-1/K-2/C-2)* | Run unlocked `Camera.app` 1x→2x trace with `idevicesyslog`. |
| C-5 | **P1** | **Camera `D331p/AVCaptureSession.plist` filter/feature deltas:** Omits `previewQualityAdjustedPhotoFilterRenderingSupported` (present on `D431`), `SemanticRenderingVersion`, `livePhotoVitalityScoringSupported`, `objectDetectionSupported`. | `camera-isp-video.md` §5.2 | No speculative patch | **UNVERIFIED** *(check post C-2)* | Test live filters/Portrait unlocked after C-2 deploys; only change plist keys proven to gate A12-supported features. |
| C-6 | **P0** | **Camera preview flicker & `IMG_0008.MOV` 2-frame freeze:** Directly tied to K-1 (`map_shared_pair`), K-2 (`IOSurfaceTransaction`), C-1 (`AppleAVE2`), and A-1 (`VirtualAudio` silence). Note `IMG_0008.MOV` (`17:49`) vs `videocodecd-180538.ips` (`18:05`). | `camera-isp-video.md` §3.3, §4 | Covered by K-1, K-2, C-1, A-1 | **UNVERIFIED** *(post K-1/K-2/C-1/A-1)* | Record 5s 1080p30 HEVC & H.264 unlocked; confirm `mvhd`/`tkhd` match `mdhd`, >100 video frames, non-silent audio, no preview flicker, zero `videocodecd` `.ips`. |

---

### Subsystem 5 — ANE / Espresso / ARKit / ML

| ID | Sev | Issue & Root Cause | Round 6 Source(s) | Commit / Current Code Reference | Status | Notes / Verification Needed |
| --- | --- | --- | --- | --- | --- | --- |
| N-1 | **P0** | **ANE / Espresso compilation failure (`status=-2`, `ANE device not open`):** **3,241 `<Error>` lines / 15s (79% of all device errors!)** across `mediaanalysisd` (`2,015`), `ANECompilerService` (`692`), `aned` (`534`). `cp=65552` (CPU/MPS) succeeds; `cp=65568` (ANE) fails 100%. `22H390` `H11ANE` lacks `24B156` keys `ANEDevicePropertyBondedModeSupported` and `ANEDevicePropertyNumANEs` (or `24B156` `ANECompilerService` dropped `h11` IR support). Blocks SCML, Vision, SceneNet, IVS, Blur. | `system-audit.md` #2 | **No fix in `d990e9c..96fc7e0`** | **UNFIXED** | Disassemble `24B156` `-[_ANEEspressoIRTranslator translateModelAt:key:outputPath:]` and `ANEDeviceInfo` (plus capture unredacted Espresso error) to distinguish missing IORegistry properties vs dropped `h11` compiler backend vs userclient ABI mismatch. |
| N-2 | **P1** | **`Measure` crash-loop in `ARKitCore: -[ARSISemanticSegmentationTechnique _prepareOnce:]+1616` (3x):** Likely downstream of N-1 (ANE/Espresso model load). | `system-audit.md` #4, `games-app.md` §2.2, `maps-weather-findmy.md` §1.1 | **No fix in `d990e9c..96fc7e0`** | **UNFIXED** | Disassemble `ARKitCore+0x8a1a4` and re-test `Measure` after N-1 is resolved. |

---

### Subsystem 6 — Power, Battery & Thermal

| ID | Sev | Issue & Root Cause | Round 6 Source(s) | Commit / Current Code Reference | Status | Notes / Verification Needed |
| --- | --- | --- | --- | --- | --- | --- |
| P-1 | **P2** | **`dasd` `50x/15s`: `VirtualTemperature unavailable across all AppleSmartBatteryPack nodes`:** `24B156` `dasd` reads `BatteryData[@"VirtualTemperature"]`, while `22H390` published `"VirtualTemperature"` only at the top level of `AppleSmartBattery`. | `system-audit.md` #9 | `7f0fe14`, `1631b79`; `Sources/Liter8Core/Resolvers/Kernel/KernelHybridBatteryPackResolver.swift:32-36,236-246,977-1041` (`kernel.hybrid-battery-pack.batterydata-virtualtemp`), wired in `KernelPlanResolvers.swift:201` & `ReleaseFixtureTests.swift:626` | **UNVERIFIED** *(fix in HEAD)* | Rebuild `boot-hybrid-sep` & reboot; confirm `BatteryData.VirtualTemperature` appears in `ioreg -r -c AppleSmartBattery` and `dasd` errors drop to `0`. |
| P-2 | **P2** | **`powerd`: `_readPackAndBankBatteryData: bank[0] not found in IORegistry (bankCount=1)`:** `KernelHybridBatteryPackResolver.swift` contains **zero** `bank`/`Bank` handling — only `AppleSmartBatteryPack`, `ID=0`, `PackIndex=0`, and `BatteryData.VirtualTemperature` mirror. | `system-audit.md` #9 | `KernelHybridBatteryPackResolver.swift` (no `bank` symbol/patch found) | **UNFIXED** | Disassemble `24B156` `powerd` `_readPackAndBankBatteryData` to find the exact queried class/property schema before extending `KernelHybridBatteryPackResolver`. |

---

### Subsystem 7 — Passcode, CoreAuth & Keychain/SEP

| ID | Sev | Issue & Root Cause | Round 6 Source(s) | Commit / Current Code Reference | Status | Notes / Verification Needed |
| --- | --- | --- | --- | --- | --- | --- |
| S-1 | **P0** | **`24B156` broke `l8localauth.dylib` (`LAPSPasscodeType` → `LACPasscode`; `MKBAdapter` `_verifyPasscode:options:` → `*contextRef:*` & `*ForUserId:`):** Plus `PasscodeAndBiometricsSettings.framework` added in `24B156`. | `passcode.md` §4.1, §4.3, §7 | `fca7eea`; `device/localauthfix/l8localauth.m:555-568,1460-1522,1688` (host tests passed; rebuilt `device/localauthfix/l8localauth.dylib` & `device/payload-roothide/tweaks/TweakInject/l8localauth.dylib`, SHA `4a4af884...`) | **UNVERIFIED** *(fix in HEAD & staged; live device still has `Dec 18` `b8bb641b...`)* | Deploy updated `l8localauth.dylib`, handle S-2 stale DB, arm `.liter8-localauth`, restart `coreauthd`/`Preferences`/`SpringBoard`, and test Turn On (4/6-digit), Lock/Unlock, backoff, Change, Turn Off, and reboot persistence. |
| S-2 | **P1** | **`.liter8-localauth` disarmed & stale `Dec 18` `com.liter8.passcode.db` hazard on live device:** `sshrd_provision.sh:1940` renames `.liter8-localauth` to `.pre-provision` on every provision run; meanwhile `com.liter8.passcode.db` (`96` B `L8PC` v1 simple-6 from Dec 18) exists on the live device — arming blindly would immediately lock SpringBoard with an unknown legacy PIN. | `passcode.md` §1, §3, §5 | `87066f9`; `device/sshrd_hybrid_transplant.sh:1544,1548` safely **refuses** to arm when `com.liter8.passcode.db` exists (arms on clean installs only). `device/sshrd_provision.sh:1940` still sets `.liter8-localauth` aside on re-provision. | **PARTIAL** | (1) Back up/remove stale Dec 18 `com.liter8.passcode.db` on live phone before arming (with operator confirmation). (2) Ensure `fw hybrid-provision` does not arm an outdated `Dec 18` `l8localauth.dylib` when `--runtime-dir` is omitted. (3) Note re-running `sshrd_provision.sh` disarms `.liter8-localauth` until `sshrd_hybrid_transplant.sh` runs again. |
| S-3 | **P2** | **`coreauthd` `LACPasscodeHelper -verifyPasscode:` / `LACPasscodeMKBHelper -verifyPasscodeUsingMKB:` & `contextRef` extraction paths:** Unhooked; `SBUIPasscodeLockViewFactory` style ints & `lockState=2` also measured only on `22H390`. | `passcode.md` §4.4 | — | **UNVERIFIED** *(watch during live S-1 test)* | Watch `oslog` for verification/unlock failures or sandbox denials accessing AppGroup `var/mobile/Library/{Preferences/com.liter8.passcode.db,l8acm.master}`. |
| S-4 | **P3** | **`$JB/usr/bin/sha256sum /usr/lib/l8coreauth.dylib` reported `ENOENT` on live device:** Likely same RootHide CLI path-redirection bug as B-4 (`$JB/usr/bin/{ls,cat}`). | `passcode.md` §3, §6 | — | **UNVERIFIED** | Verify `/usr/lib/l8coreauth.dylib` with stock/non-jbroot readback. |
| S-5 | **P3** | **`sshrd_hybrid_transplant.sh:1544,1548` auto-arm policy tension:** `passcode.md` §5.2 noted `AGENTS.md` guidance against silently making optional features default-on, whereas `87066f9` now auto-arms `.liter8-localauth` on fresh hybrid transplants when `com.liter8.passcode.db` is absent. | `passcode.md` §5.2 | `87066f9`; `device/sshrd_hybrid_transplant.sh:1544,1548` | **PARTIAL** *(intentional design choice; verify doc/opt-out)* | Confirm intended default-on policy for fresh hybrid transplants (`rm "$JB/.liter8-localauth"` stays available over SSH via `kHardDeny` `dropbear`). |

---

### Subsystem 8 — RootHide Isolation, Launchd Injection & Hygiene

| ID | Sev | Issue & Root Cause | Round 6 Source(s) | Commit / Current Code Reference | Status | Notes / Verification Needed |
| --- | --- | --- | --- | --- | --- | --- |
| R-1 | **P1** | **Empty blacklist / default-open injection of 7 images + 3 Seatbelt `.jbroot` tokens into every App Store app:** `RootHideConfig.plist` absent; `l8roothidehooks` hiding inactive. | `app-env-compat.md` §2.1-2.3, §2.6 | `20a5795`, `1f4281d`; `device/install_bootstrap.sh:1087-1125`, `device/finalize.sh:1572-1636` seed `settings.whitelistMode = true` when absent (RootHide only, preserves existing config) | **UNVERIFIED** *(in HEAD; not yet run on live device)* | Run updated `finalize.sh` on live device, relaunch test App Store app, verify `lhookctl status` shows `whitelistMode`, zero Liter8 images in `usedImages`, and `sileo://`/`irisin://` hidden. |
| R-2 | **P1** | **`lhook_is_blacklisted()` fail-open on unreadable/oversized `Info.plist`:** Returned `0` (inject) even in `whitelistMode`. | `app-env-compat.md` §2.7, §3 | `20a5795`; `device/launchdhook/lhook_blacklist.h:1602-1620` (`return whitelist_active ? 1 : 0`) | **UNVERIFIED** *(in HEAD; `payload-roothide/lhook.dylib` is STALE)* | Rebuild/stage `lhook.dylib` into `payload-roothide/`, deploy, verify host tests + live launch. |
| R-3 | **P1** | **`systemhook.dylib` & `l8hybrid27.dylib` injected unconditionally + `xpcproxy` dropping `l8hybrid27.dylib` + `DYLD_INSERT_LIBRARIES` leak:** `kIcons` injected into every process; `add_hybrid27` injected into `<UUID>/*.app`, ignored `DISABLE_TWEAKS=1`, omitted `kSelf` for `xpcproxy` (so `audiomxd`/`backboardd` lost `l8hybrid27.dylib` at early boot!), and leaked `DYLD_INSERT_LIBRARIES=/usr/lib/l8hybrid27.dylib` solo. | `app-env-compat.md` §2.3-2.4, `haptics.md` §1.2, §2.3 | `20a5795`, `dd06c11`; `device/launchdhook/lhook.c:526-551,831-862,1097-1123` (`add_icons`, `is_user_container_app`, `h27_allowed_target`, `add_proxy_self`); `device/hybrid27fix/l8hybrid27.c:1029-1105` (`l8hybrid27_scrub_solo_env` constructor) | **UNVERIFIED** *(in HEAD; `payload-roothide/{lhook,l8hybrid27}.dylib` are STALE)* | Stage fresh `lhook.dylib` & `l8hybrid27.dylib`, deploy, reboot, check `proc_pidinfo` / `ps eww` for `backboardd`/`audiomxd`/`videocodecd` (must map `l8hybrid27.dylib`), `iconservicesagent` (must map `systemhook.dylib`), ordinary App Store app (must map neither), and solo `DYLD_INSERT_LIBRARIES` scrubbed. *(Note: `lhookctl disable` still keeps `l8hybrid27.dylib` on non-containerized system processes intentionally via `hybrid27_pid1_active`.)* |
| R-4 | **P1** | **Overbroad `l8files.plist` & `l8files.m` injecting `l8files.dylib` into third-party apps:** `Discord` and `Measure` mapped `l8files.dylib` via 5 framework bundle IDs (`FileProvider`, `CloudDocs`, `DocumentManagerCore`, `BrowserEngineKit`, `CloudKitDaemon`) and unguarded `objc_getClass` fallback. | `app-env-compat.md` §2.5 | `20a5795`; `device/filesfix/l8files.plist:15-20` (5 framework IDs removed), `device/filesfix/l8files.m:286-292` (guarded by `[bundleID hasPrefix:@"com.apple."]`) | **PARTIAL** *(`device/payload-roothide/tweaks/TweakInject/l8files.{dylib,plist}` are **STALE**!)* | Re-stage `l8files.{dylib,plist}` into `payload-roothide/`, deploy, and verify `Files.app`/`MobileSafari` still work while third-party apps never map `l8files.dylib`. |
| R-5 | **P2** | **`etc/lhook.deny` drift (missing `irisind`, `irisin-install`, `irisin-cli`):** Live `<jbroot>/etc/lhook.deny` pre-dated Irisin, and `lhook.c:540` skips `kDefaultDeny` when `etc/lhook.deny` exists. | `app-env-compat.md` §2.7 | `1f4281d`; `device/launchdhook/lhook.deny` has all 3; `device/finalize.sh:1639-1662` now unconditionally merges missing entries in RootHide mode (removed old conditional block) | **UNVERIFIED** *(in HEAD; not yet run on live device)* | Run `finalize.sh --check` then apply on live phone; confirm all 3 entries present in `<jbroot>/etc/lhook.deny`. |
| R-6 | **P2** | **`l8roothidehooks` `lsd` hook encodings unverified on `24B156`:** `SpringBoard` snapshot hiding confirmed, but all 6 `lsd` selectors (`_LSURLOverride`, `_LSCanOpenURLManager`, `_LSDOpenClient`) were never checked in `os_log` on live `24B156`. | `app-env-compat.md` §2.6 | `device/roothidehooks/l8roothidehooks.m:62-68,854-929` (no change in `d990e9c..96fc7e0`) | **UNVERIFIED** | Check `os_log` for `l8roothidehooks: lsd hooks installed ...` and test `canOpenURL:` for `sileo://`/`irisin://` from a blacklisted app. |
| R-7 | **P2** | **World-readable `/private/var/tmp/lhook.log` (`0644`):** PID 1 log was `0644`. | `app-env-compat.md` §2.7 | `20a5795`; `device/launchdhook/lhook.c:623-685` sets `0600` + `fchmod` for PID 1 | **UNVERIFIED** *(in HEAD; `payload-roothide/lhook.dylib` is STALE)* | Stage/deploy `lhook.dylib` and verify `/private/var/tmp/lhook.log` is `0600` on next boot. |
| R-8 | **P2** | **World-readable `.liter8-hybrid27-donor.state` (`0644`):** Fixed in `20a5795`. | `app-env-compat.md` §2.7 | `20a5795`; `device/sshrd_hybrid_transplant.sh:1007,1332,1450,1536` (`chmod 0600`) | **UNVERIFIED** *(in HEAD; not yet re-run on device)* | Confirm `0600` after next `fw hybrid-provision`. |
| R-9 | **P2** | **World-readable `.liter8-hybrid27-pid1` (`0644`), `.liter8-hybrid27-trace` (`0644`), and live `/private/var/tmp/` leftovers:** `sshrd_hybrid_transplant.sh:1543,1547` still sets `chmod 0644` on `.liter8-hybrid27-pid1` (check non-root daemon UIDs like `audiomxd` before tightening!), does not tighten or disarm `.liter8-hybrid27-trace` outside `--rollback`, and does not remove stale `/private/var/tmp/{r5_prod_probe,l8usermanager.plist.bak}` or unused `/usr/lib/*.orig` backups (`l8coreauth`, `l8pair`, `l8remotepairing`). | `app-env-compat.md` §2.7, §3 Layer 3 | `device/sshrd_hybrid_transplant.sh:279-284,1543,1547` | **PARTIAL** | Verify UID of `audiomxd` (`mobile`) vs `l8hybrid27_trusted_marker_file` before restricting `.liter8-hybrid27-pid1`; set `.liter8-hybrid27-trace` to `0600` / disarm on non-debug boots; clean up one-off `/private/var/tmp/` probes (note: `r6_*` / `cvmtl_one` / `verify_slot_stride` cleanup also noted pending `/bin/rm` in `games-app.md` §6). |
| R-10 | **P3** | **Direct `scp_put` (non-atomic) for `l8hybrid27.dylib` & transient stale write when `--runtime-dir payload-roothide`:** `sshrd_hybrid_transplant.sh:1517` overwrites `/mnt1/usr/lib/l8hybrid27.dylib` directly instead of `.liter8-new` + atomic `mv -f`; line `816` also copies `rdir/l8hybrid27.dylib` before line `1517` replaces it. | This audit | `device/sshrd_hybrid_transplant.sh:816,1492-1538` | **PARTIAL** | Stage `l8hybrid27.dylib` atomically via `.liter8-new` + SHA-256 check + `mv -f`, and skip `rdir/l8hybrid27.dylib` in `apply_runtime_overlay()` when `--dylib` is provided. |
| R-11 | **P3** | **Residual `0755` `/usr/lib/{lhook,systemhook.dylib,l8*.dylib}` paths:** Stat-able by sandboxed probes. | `app-env-compat.md` §3 Layer 3 | Architectural (no kernel hide hack proposed) | **UNFIXED** *(accepted residual)* | Documented; remove stale `.orig` backups if no longer needed for rollback. |

---

### Subsystem 9 — Bootstrap, `su`/PAM, `l8roothide` & RootHide CLI Tooling

| ID | Sev | Issue & Root Cause | Round 6 Source(s) | Commit / Current Code Reference | Status | Notes / Verification Needed |
| --- | --- | --- | --- | --- | --- | --- |
| B-1 | **P1** | **`su` / `su root` fails (`UNIX authentication refused` / `su: Sorry`):** Procursus `master.passwd` ships `root` locked (`!`) while `prep_bootstrap.sh` sets only `mobile` (`501`). | `su-pam.md` §1-5, §Phase 2 | `1f4281d`; `device/finalize.sh:471-614` (copies `mobile` hash only when `root` locked, atomic `0600` rewrite, `pwd_mkdb -p -d "$ETC_DIR" "$MP"`, rollback on error, `--check` support, line `3034` summary updated) | **FIXED** *(live-verified in `su-pam.md` §Phase 2)* | `mobile -> su root -c id` (`RC=0`), wrong pw (`RC=1`), `sudo -k id` (`RC=0`), `root -> su mobile -c id` (`RC=0`), custom unlocked `root` preserved. |
| B-2 | **P2** | **`l8roothide rerandomize` skipped `pwd_mkdb` after rewriting `etc/master.passwd`:** Could leave `pwd.db`/`spwd.db` stale on rootless-style paths containing `.jbroot-*`. | `su-pam.md` Secondary #3, §Phase 2 | `1f4281d`; `device/roothide/l8roothide.c:408-496,740-799` (runs `pwd_mkdb -p -d <etc_dir> <mp_path>` when `master_passwd_changed == 1`); rebuilt `device/roothide/l8roothide` (`9630ded5...`) | **UNVERIFIED** *(in HEAD & rebuilt; not yet deployed to `/usr/local/bin/l8roothide`)* | Deploy via next `sshrd_provision.sh` or `fw hybrid-provision --runtime-dir`. |
| B-3 | **P2** | **`su -` / `su -l` fails with `su: failed to create session.` (even as `root`):** Upstream `shell-cmds` `su` calls `_setaudit_addr(&aia, 0x30)` without tolerating `ENOSYS`/`EPERM` (unlike `_getauid`). | `su-pam.md` Secondary #1 | Out of scope for runtime hook | **UNFIXED** | Upstream Procursus/RootHide `shell-cmds` packaging fix (do not hook setuid `su`). |
| B-4 | **P3** | **`$JB/usr/bin/{ls,cat}` return `ENOENT` on `/var/mobile/Library/...` & `/private/var/MobileAsset/...`:** Stock `/bin/ls` and `/bin/cat` succeed on the exact same paths. | `system-audit.md` #13, `audio.md` §2.1, `camera-isp-video.md` §2, `haptics.md` §2.1, `passcode.md` §3 | **No fix in `d990e9c..96fc7e0`** | **UNFIXED** | Inspect `$JB/usr/bin/ls` (`otool -L`) and RootHide `libvrootapi` path rewriting; ensure scripts keep using `/bin/ls`, `/bin/cat`, raw `unlink`, etc. |
| B-5 | **P3** | **Latent `pam_group.so` `group=admin,wheel` behavior:** Currently returns `PAM_SUCCESS` via `fail_safe` because `"admin,wheel"` is not split on `,`; a future `libpam-modules` update could block `mobile -> su`. | `su-pam.md` Secondary #2 | Watch item only (do not mutate `$JB/etc/group`) | **UNFIXED** *(latent watch item)* | Monitor on `libpam-modules` upgrades. |
| B-6 | **P3** | **`Tests/test_hybrid_rootfs.py:963` mock `master.passwd` had `mobile:*:`:** Flagged in `su-pam.md:217`. | `su-pam.md` §Phase 2 follow-up | **Verified already updated** in `HEAD` (`Tests/test_hybrid_rootfs.py:963-969` uses `$6$mocksalt$...`) | **FIXED** | Doc note in `su-pam.md:217` is stale. |
| B-7 | **P3** | **`Tests/python-workflow-tests.py:5131` mock `master.passwd` had `mobile:*:`:** Flagged in `su-pam.md:218`. | `su-pam.md` §Phase 2 follow-up | **Verified already updated** in `HEAD` (`Tests/python-workflow-tests.py:5131-5137` uses `$6$mocksalt$...`) | **FIXED** | Doc note in `su-pam.md:218` is stale. |

---

### Subsystem 10 — Location, Maps, Weather, Find My, `chronod`, `gpsd`

| ID | Sev | Issue & Root Cause | Round 6 Source(s) | Commit / Current Code Reference | Status | Notes / Verification Needed |
| --- | --- | --- | --- | --- | --- | --- |
| L-1 | **P1** | **Weather map & `com.apple.MapKit.SnapshotService` crash (`VectorKit received null texture from Metal`, 2x each):** Exact same `map_shared_pair` `isTiled != 0` → `AGXMetalA12` `nil` texture root cause as **K-1**. | `maps-weather-fm.md` §1-3 | Fixed in `HEAD` via **K-1** (`d990e9c`) | **UNVERIFIED** *(tracked under K-1)* | Re-run `vk_slot_skew_probe` (`nil=0 tiled=0`), open Weather map, check zero `Weather`/`SnapshotService` `.ips`. |
| L-2 | **P1** | **Find My pure black map background (pins & UI sheet render):** Blocked from live reproduction by device lock (`FBSOpenApplicationErrorDomain Code=7`). Directly exposed to **K-1** and **K-2** (`MDDisplayLayer` `CAMetalLayer` fences + `FMMapSnapshotter`). | `maps-weather-fm.md` §4 | Covered by **K-1** + **K-2** (no speculative `VectorKit`/`FindMy` patch) | **UNVERIFIED** *(blocked on lock + post K-1/K-2)* | Unlock and test Find My & Apple Maps after K-1 + K-2; capture `idevicesyslog` if still black. |
| L-3 | **P2** | **`chronod` / `replicatord` / `contextstored` / `healthappd` / `callservicesd` `QuartzCore: query_displays()` `SIGABRT` (53 `.ips`):** `50/53` correlate 1-for-1 with Round 4 `backboardd` crash storm (`09:53..10:15`, now resolved). `3/53` are 1× cold-boot `chronod` hitting the `5.0 s` retry timeout during early `backboardd` init; auto-recovers in `3 s`. | `chronod-gpsd.md` §1, `system-audit.md` #7 | No patch recommended | **BENIGN / WONTFIX** *(self-recovering cold-boot race; early-boot `0xfb294002` vs `-308` uncaptured)* | Monitor only if `backboardd` startup regresses >`5 s`. |
| L-4 | **P2** | **`com.apple.gpsd` `runs=16->19`, `last exit code = 255`:** Zero `.ips` crashes. `GpsdRuntime::forceExit()` unconditionally calls `_exit(-1)` (`255`) even on clean `noClient` `EXIT` or `SIGTERM`. | `chronod-gpsd.md` §2, `system-audit.md` #6, `maps-weather-fm.md` §1 | No patch justified | **BENIGN / WONTFIX** *(exit 255 is stock behavior)* | — |
| L-5 | **P3** | **`gpsd` prior `15` exit reasons & outdoor GNSS fix unverified:** Did not capture `#runtime,forceExit,reason,...` on idle exits (could include error callers like `OpenComm`/`QueueHang`/`ResponseFailure`), nor outdoor GNSS fix, nor `22H390` vs `24B156` `gpsd` diff. | `chronod-gpsd.md` §2.3 | — | **UNVERIFIED** | Capture undisturbed idle-to-exit `oslog -p gpsd` window + outdoor fix test. |

---

### Subsystem 11 — Pointer-Tag Corruption, Cellular, IPC & System Audit Items

| ID | Sev | Issue & Root Cause | Round 6 Source(s) | Commit / Current Code Reference | Status | Notes / Verification Needed |
| --- | --- | --- | --- | --- | --- | --- |
| U-1 | **P1** | **`Runner` (`notes.3u`) ObjC/pointer-tag corruption & nib-decoder crashes (4x):** `SIGSEGV` at `0x7000000002098333` / `0x680000000209fad4` (same `0x48..0x70` high-byte class as prior `Discord-150427` & `AegirPoster-134444`) plus `UINibDecoder` `_objc_fatal` / `objc_release_x8`. | `system-audit.md` #5 | **No fix in `d990e9c..96fc7e0`** (R-1 `whitelistMode` will launch `Runner` uninjected by default, serving as an immediate discriminating test!) | **UNVERIFIED** *(needs stock-vs-injected A/B test)* | Launch `notes.3u` with injection disabled (`whitelistMode`) vs enabled to separate RootHide/`l8files`/ElleKit from a `22H390` kernel / `24B156` `libobjc` PAC/TBI issue. |
| U-2 | **P2** | **`Preferences` `0x8BADF00D` 10s watchdog in `SettingsCellularUI` (`3x` all-time):** `-[PSUICarrierSpaceManager capabilities]+260` blocks main thread waiting on `CommCenter` (`SliceManager empty`). Known cellular/baseband gap. | `system-audit.md` #10, `thumbnails-iosurface.md` §3.3 | **No fix in `d990e9c..96fc7e0`** (matches `BACKLOG.md:6`) | **UNFIXED** | Check whether `CommCenter` hangs on `carrierSpaceCapabilities` XPC reply. |
| U-3 | **P2** | **`libxpc` `Failed to derive connection port; error 0xf` (`14x/15s`):** Open from Round 5 (`mach_port_construct` flags `0xe00`/`0xf000` in `22H390` vs `0x1fc00` in `24B156`). | `system-audit.md` #12 | **No fix in `d990e9c..96fc7e0`** | **UNFIXED** | Kernel callee trace before modifying IPC port flags. |
| U-4 | **P3** | **`runningboardd` rejecting `SpringBoard` launch entitlement (`1x/15s`):** `osservice<com.apple.SpringBoard>:370 is not entitled to launch processes`. | `system-audit.md` #14 | **No fix in `d990e9c..96fc7e0`** | **UNFIXED** | Check `SpringBoard` `com.apple.runningboard.launchprocess` entitlement on `24B156`. |
| U-5 | **P3** | **`mmaintenanced` missing `/private/var/hardware/dramecc/memory_errors.db`:** Directory absent on `d331pap`. | `system-audit.md` #14 | No fix | **BENIGN / WONTFIX** *(unless retry storm)* | Low priority; verify retry rate. |
| U-6 | **P3** | **`tccd` refusing non-bundle `/usr/libexec/UserEventAgent` for `kTCCServiceMicrophone` (`1x/15s`):** Minor non-bundle TCC attribution refusal. | `system-audit.md` #14 | No fix | **UNFIXED** *(low priority)* | Re-check post A-1. |
| U-7 | **P3** | **`NewsToday2` Biome `allowedClasses` fault & `NewsScoringService` `noContainer` fault:** Prior `22H390` Biome schema drift / missing container flags. | `system-audit.md` #14 | No fix | **UNFIXED** *(low priority)* | Not blocking core OS. |
| U-8 | **P3** | **`us.diatr.shshd` exit `1`:** Third-party plist invokes `$JB/bin/sh /usr/libexec/shshd-wrapper` without `.jbroot-*` prefix on `argv[1]`. | `system-audit.md` #14 | External tweak plist (not Liter8 core) | **UNFIXED** *(3rd-party)* | — |
| U-9 | **P3** | **`com.apple.webinspectord` exit `1` & `webbookmarksd` missing password-icons dir:** Minor / expected when Web Inspector idle; SQLite data-protection strip (`MNT_CPROTECT` absent) and `personaAttributesForPersonaType` `EPERM` are known. | `system-audit.md` #14, §4 | No fix | **BENIGN / WONTFIX** | — |
| U-10 | **P2** | **`ResetCounter-2026-12-19-173523.ips` (`wdog,reset_in1`, `Boot failure count: 1`, `Boot stage: 0x0`):** Noted on the `17:35` boot in `system-audit.md` §1 footer. | `system-audit.md` §1 | Not investigated in Round 6 | **UNVERIFIED** *(needs triage if recurring)* | Check whether subsequent boots also emit `ResetCounter` or if it was from a forced reset. |
| U-11 | **P2** | **`wifid` `32` `<Error>` lines / 15s (`LQM-WiFi` zero-traffic telemetry):** Noted in `system-audit.md` §4 without root-cause trace. | `system-audit.md` §4 | Not investigated in Round 6 | **UNVERIFIED** | Verify Wi-Fi throughput/stability and whether `LQM-WiFi` is idle noise. |

---

### Subsystem 12 — Preboot Cryptex, CLI Workflow & Integration / Hygiene

| ID | Sev | Issue & Root Cause | Round 6 Source(s) | Commit / Current Code Reference | Status | Notes / Verification Needed |
| --- | --- | --- | --- | --- | --- | --- |
| W-1 | **P1** | **Preboot Cryptexes over `22H390` auto-sync & subcache `.19` verification:** Added `dscA12BasebandBootStrategyPatch` (`.19`) header verification and auto-sync when `.01` or `.19` is missing/mismatched. | Post-R6 commit | `256e5e8`; `device/sshrd_hybrid_transplant.sh:1024-1139`; `scripts/hybrid_rootfs.py` (`.19` check in `verify_bundle`) | **FIXED** *(unit-tested in `Tests/hybrid-provision-tests.py`; live deploy check pending)* | Run `fw hybrid-provision --check` against live device Preboot. |
| W-2 | **P1** | **`fw hybrid-provision` missing `--sync-cryptex` and `--runtime-dir` CLI flags:** Exposed in ArgumentParser, `FirmwareScriptRunner`, and `device_hybrid_provision.py` (with rollback conflict validation and env sanitization). | Post-R6 commit | `ff67479`; `Sources/Liter8CLI/FirmwareCommands.swift:697-749`, `FirmwareScriptRunner.swift:154-167`, `scripts/device_hybrid_provision.py:107-115` | **FIXED** | Cleanly wired across Swift→Python→zsh. |
| W-3 | **P1** | **Stale `device/payload-roothide/` artifacts (`l8hybrid27.dylib`, `lhook.dylib`, `l8files.dylib`, `l8files.plist`):** See §1.2 item 1 for exact sizes/SHA-256 table. | This audit | `device/payload-roothide/*` vs `device/{hybrid27fix,launchdhook,filesfix}/*` | **PARTIAL** *(sources rebuilt; `payload-roothide` not refreshed)* | Refresh `device/payload-roothide/` from current built outputs before running `sshrd_provision.sh` or `fw hybrid-provision --runtime-dir`. |
| W-4 | **P2** | **Stale `l8hybrid27` host/README/test gap vs `dlsym`:** `device/hybrid27fix/l8hybrid27.c` omits `dlsym` `AVEEncoderRegister` interpose; `device/hybrid27fix/README.md:103-105` flags `videocodecd` runtime unverified. | `screen-recording.md` §4, this audit | `device/hybrid27fix/l8hybrid27.c:955-1005`, `README.md:103-105` | **PARTIAL** | Verify `VideoToolbox` → `ave.videoencoder` contract before claiming C-1 resolved. |
| W-5 | **P2** | **Stale `device/sshrd_hybrid_transplant.sh:1544` arming vs old on-device `l8localauth.dylib`:** See §1.2 item 4. | This audit | `device/sshrd_hybrid_transplant.sh:1544,1548` | **PARTIAL** | Document `--runtime-dir` requirement when provisioning older devices, or verify `l8localauth.dylib` SHA before arming. |
| W-6 | **P3** | **Fresh-install runbook & `.gitignore` updated:** `7f064d6` updated `docs/runs/IPHONE11_6_IOS27_HYBRID_RUNBOOK.md`; `96fc7e0` updated `.gitignore` for `device/payload-roothide`, compiled `personaalloc`, and local device tickets/work. | Post-R6 commits | `7f064d6`, `96fc7e0` | **UNVERIFIED** *(doc matches new flags; end-to-end fresh-install runbook not yet executed on Round 6 `HEAD`)* | Run full fresh-install smoke after Round 6 deployment. |

---

## 3. Round 5 Fixes Already Live-Verified Healthy in Round 6 (`17:35:12` Boot)

Confirmed zero regressions in `system-audit.md` §3:

- Spotlight (`searchd`): `0` err/15s, indexes actively updating (`KernelHybridVMFlagsResolver`)
- `assetsd` index drop loop: `0` err/15s
- `maild` Spotlight index: `0` err/15s
- `coreduetd.cpu_resource`: `0` new reports
- `bluetoothd` crash-loop: alive (`runs=1`), `0` err/15s
- `backboardd` `IOSurfaceQueryTransactionList`: `0` faults/15s *(Wait: note `ui-compositor.md` cited Round 5's `580/15s` active-UI rate while `system-audit.md` observed `0/15s` during an idle screen — K-2 is still required because `trap[10..12]` / `sel[57..59]` were genuinely absent in `22H390`!)*
- `mDNSResponder` `-65537`: `0` err/15s
- `mapssyncd` CoreData `134100`: `0` err/15s
- `com.apple.linguisticdata` lock dir: present and active
- `nw_channel_create_with_attributes` `SIGTRAP`s: `0` new reports

---

## 4. Hypotheses Retracted or Corrected During Round 6

| Original Claim | Correction (Primary Evidence) |
| --- | --- |
| `system-audit.md` #1: `AGXMetalA12` `argsSize = 0x68` causes `IOGPUMetalTexture.cold.4` | **False.** `24B156` `IOGPU` (`0x20d73d0d4..0x20d73d184`) only zeroes `args[0x00..0x57]` and never checks `argsSize` before `.cold.4`. The actual cause is `IOSurfaceShared` `map_shared_pair` `0xb8` vs `0xd0` skew (`games-app.md` §3.2, `thumbnails-iosurface.md` §3.1, `camera-isp-video.md` §3.3, `maps-weather-findmy.md` §2.2). |
| `chronod` / `replicatord` / `contextstored` `query_displays()` (53 crashes) is a `QuartzCore` bug | **False.** `50/53` cluster with Round 4's `backboardd` crash storm; `3/53` are benign self-recovering cold-boot timeouts (`chronod-gpsd.md` §1). |
| `com.apple.gpsd` `last exit code = 255` proves crash-looping | **False.** `0` `.ips` reports; `GpsdRuntime::forceExit()` unconditionally calls `_exit(-1)` on normal `noClient`/`SIGTERM` exit (`chronod-gpsd.md` §2). |
| `screen-recording.md`: `AQMEIO_HAL.cpp:1603` / `MDESupportedProtocols` may be separate bugs | `1603` is strictly downstream of `VirtualAudio` having no active Speaker route; `MDESupportedProtocols` is a benign missing plist key warning (`audio.md` §2.3). |
| `su-pam.md:217-218`: `Tests/test_hybrid_rootfs.py:963` and `Tests/python-workflow-tests.py:5131` still use `mobile:*:` | **Already fixed** in `HEAD` (both use mock `$6$` hashes). |

---

## 5. Cross-Reference with `docs/BACKLOG.md`

| `docs/BACKLOG.md` Item | Current Status / Mapping |
| --- | --- |
| Restore passcode functionality | **UNVERIFIED (fix in HEAD)** — see **S-1**, **S-2**, **S-3** (`fca7eea`, `87066f9`). |
| Fix cellular functionality | **UNFIXED** — see **U-2** (`SettingsCellularUI` watchdog / `CommCenter`). |
| Restore MobileBackup2 persona state | **UNFIXED** (not targeted in Round 6). |
| Validate normal Xcode/debugserver/LLDB lifecycle on-device | **UNVERIFIED** (not targeted in Round 6). |
| Fix Apple services | **UNFIXED / partial** (outside Round 6 scope; check `round7-comms-services`). |
| Update tweak-injection path for current Liter8 runtime | **PARTIAL / UNVERIFIED** — see **R-1..R-4**, **W-3**. |
| Add on-device launcher app icon for `l8reboot` | Explicit non-goal (deferred). |
| P1: Make `fw get-boot` and `fw get-rd` incremental | **UNFIXED** (host build-speed backlog; not targeted in Round 6). |

---

## 6. Recommended Round 7 Execution Order

1. **Refresh `device/payload-roothide/`** from current `device/{hybrid27fix,launchdhook,filesfix}/` outputs (fixes **W-3**, unblocks **R-2**, **R-3**, **R-4**, **R-7**, and stops `sshrd_provision.sh` from deploying stale `Dec 18` `l8hybrid27.dylib`).
2. **Pre-deploy static checks (before rebooting):**
   - Disassemble `24B156` `VideoToolbox` `ave.videoencoder` loader to confirm GOT vs `__TEXT_STUBS` and whether `AVEEncoderRegister` is resolved via `dlsym` (**C-1**, **W-4**).
   - Check `24B156` `AppleMCTF.bundle` load path (disk vs DSC) (**C-3**).
   - Disassemble `24B156` `ANECompilerService` / `_ANEEspressoIRTranslator` (**N-1**, **N-2**) and `powerd` `_readPackAndBankBatteryData` (**P-2**).
3. **Full Round 6 deploy & reboot (`boot-hybrid-sep` `2,051` records + `prepare-bundle --board-assets D331p` + `fw hybrid-provision --runtime-dir ...` + `finalize.sh`):**
   - Note: confirm with operator before removing stale Dec 18 `com.liter8.passcode.db` (**S-2**).
   - Verify live: **K-1**, **K-2**, **A-1**, **H-1**, **C-1**, **C-2**, **P-1**, **S-1**, **R-1..R-8**, **B-2**, **W-1**.
4. **Unlocked post-deploy hardware tests:** Camera 1x→2x lens switch (**C-4**), Camera filters/Portrait (**C-5**), 1080p30 HEVC/H.264 recording (**C-6**), Screen Recording mic off/on (**C-1**), Find My & Maps (**L-2**), Photos Library & Preview (**K-1**), `notes.3u` stock-vs-injected A/B (**U-1**), `l8roothidehooks` `lsd` hook registration (**R-6**).
5. **Follow-up code fixes:** `l8hybrid27.dylib` atomic `scp_put` + skip duplicate `rdir` copy (**R-10**), `.liter8-hybrid27-pid1`/`.liter8-hybrid27-trace` permission & cleanup (**R-9**), dead `include_virtualaudio_fix` param in `build_donor_overlay_manifest()` (**A-2**), `K-3` (`SwapEnd` brightness/EDR/blit parity), `U-3` (`libxpc` `0xf`), `B-4` (`$JB/usr/bin/{ls,cat}` RootHide path rewriting).
