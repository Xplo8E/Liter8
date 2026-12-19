# Hybrid iOS 27.2.1 (`24B156`) on `22H390` A12 (`iPhone11,6` / `d331pap`) — Round 4 Track 2: Media, Camera, Audio, Haptics & Photos

Date: 2026-12-19
Scope: Track 2 (`media-camera-audio`) software compatibility audit and fixes.
Non-goals: Non-hybrid `boot-sep` (274 records on `22H390`) is untouched; Skywalk `os_channel_init_ring` crashes are Track 1's domain.

## 1. Executive Summary

| Symptom | Confirmed Root Cause(s) | Fix Implemented | Status |
| --- | --- | --- | --- |
| Audio output/input and vibration/haptics fail | Live device (`work-d331pap-hybrid27/hybrid-bundle/hybrid-bundle.json`, 179 donor files, **no `boardAssets`**) is missing **all** `22H390` `D331p` audio, haptic, IR, and `MediaExperience` assets (only donor `D421`/`D431` exist). `scripts/hybrid_board_assets.py` also omitted `System/Library/Audio/Tunings/IRs/{board}`. | Added `System/Library/Audio/Tunings/IRs/{b}` to `scripts/hybrid_board_assets.py` (297 → **298** files, **24,011,950 B**) and added fail-closed `boardAssets` consistency verification to `scripts/hybrid_rootfs.py` `verify_staged_bundle()`. | Static + DMG + unit verified; **hardware unverified** until re-bundled with `--board-assets D331p` and deployed. |
| Camera opens slowly and previews black (front & rear) | Live device is missing **all 40** `22H390` `D331p`/`g11p` camera, ISP, `MediaToolbox`, `ACTFramework`, `CMImaging`, `Portrait`, `AppleCVAPhoto`, and `VideoProcessors` assets (16,667,704 B). `AppleH10CameraInterface` dispatch table (94 entries) is identical between `22H390` and `24B156`, and `AppleH10CamIn` reports `FirmwareLoaded = Yes`. | Covered by the same `D331p` board-asset bundle (`--board-assets D331p`). | Static + DMG + live `ioreg` verified; **hardware unverified** until deployed (`H10ISP` `0xE00002E3` must be re-checked after asset install). |
| Photos thumbnails render at wrong resolution with green background in empty regions | **Confirmed kernel-userland ABI break:** `IOSurfaceRootUserClient` selectors `27` (`set_bulk_attachments`) and `28` (`get_bulk_attachments`) grew from `0x90` (`22H390`) to `0xa0` (`24B156`). Every `24B156` `IOSurfaceSetBulkAttachments` call fails in IOKit with `kIOReturnBadArgument` (`0xe00002c2`). Whether this alone accounts for the green thumbnails vs. a separate `AGXMetalA12` / `AspectLong120_ASTC` (`4531`) or `YCbCr` zero-fill mismatch remains unverified on hardware. | Implemented `KernelHybridIOSurfaceResolver` (85 records, 80-word trampoline in `com.apple.kernel.__TEXT_EXEC` with `headSlackWords = 2048`) to bridge `sel[27]` (`0xa0 -> 0x90`, clamping `dirtyMask & 0x3ffff`), restricted `sel[84]` (`bi = 0xa0`), and `sel[28]` (`0x90 -> 0xa0`, zeroing `[0x74..0x9f]`). Restricted `sel[85]` stays denied (`kIOReturnNotPermitted`). | Resolver + tests implemented; **requires wiring into `KernelPlanResolvers.swift` and hardware test in Photos (also test regenerating `.ithmb`).** |

---

## 2. Evidence by Layer

### 2.1 Live Device Inspection (`iPhone11,6` / `00008020-00121D563E32002E`, 744-record boot)

**Processes running (`ps ax`):** `audiomxd[1148]`, `audioaccessoryd[84]`, `cameracaptured[1145]`, `mediaanalysisd[385]`, `assetsd[265]`, `videocodecd[316]`, `SpringBoard[1150]`, `backboardd[72]`.

**`ioreg` hardware driver state:**
- `AppleHapticsSupportCallan`: active, `FirmwareVersion = "2.19.0"`, `ControllerVersion = "2.02.08"`, `MatchingCoeffBinFound = Yes`, `DeviceOpenedByEventSystem = Yes` (`TimeStampsMs`: `FirmwareSetUp = 66101`).
- `AppleCS42L75Audio`: active, `DeviceAttached = Yes`.
- `AppleCS35L27Amp`: active, `DeviceAttached = Yes`, `AmpImonCalibrationSuccess = Yes`.
- `AppleAOPAudioController`: active (`input samples per sec = 16000`, `channels per frame = 2`).
- `AppleH10CamIn`: active, `FirmwareLoaded = Yes`, `FrontCameraExpected = Yes`, `ISPFirmwareLinkDate = "Apr 28 2026 - 23:43:43"`.
- `AppleJPEGDriver`: active, `Fast Clock frames_0 = 6440`, `Norm Clock frames_0 = 3097`, `Fast Clock frames_1 = 352`, `Norm Clock frames_1 = 107`.
- `AppleM2ScalerCSCDriver`: active, `ScalerUsage_0 = 2952`.

**Board-asset presence check on live device:**
- **MISSING:** `/Library/Audio/Tunings/D331p/Haptics/hapticengineconfig.plist`, `/System/Library/Audio/Tunings/D331p`, `/System/Library/Audio/Tunings/IRs/D331p`, `/System/Library/PrivateFrameworks/MediaExperience.framework/D331p`, `/System/Library/PrivateFrameworks/CMCapture.framework/D331p`, `/System/Library/Isp/afpp/d331p/ispane.afpp`, `/System/Library/PrivateFrameworks/CMImaging.framework/g11p/pipelines.g11p`, `/System/Library/Frameworks/MediaToolbox.framework/D331p`, `/System/Library/PrivateFrameworks/ACTFramework.framework/D331p`, `/System/Library/PrivateFrameworks/AppleCVAPhoto.framework/Resources/g11p/pipelines.g11p`, `/System/Library/PrivateFrameworks/Portrait.framework/g11p/pipelines.g11p`, `/System/Library/VideoProcessors/UB.bundle/g11p/pipelines.g11p`, `/System/Library/EventTimingProfiles/D331p.Default.plist`, `/System/Library/PPM/BatteryModels/D331p`.
- **On-device directories contain donor `D421`/`D431` only:**
  - `/Library/Audio/Tunings`: `D421`, `D431`, `DialogueAnchorAnalyzer`, `Generic`
  - `/System/Library/Audio/Tunings`: `D421`, `D431`, `Generic`, `IRs` (`IRs/D421/d42_XTCIR_default.ir` present; no `D331p`)
  - `/System/Library/PrivateFrameworks/CMCapture.framework`: `D421`, `D431`
- **PRESENT (already overlaid or native):** `/System/Library/Extensions/AGXMetalA12.bundle/ds.g11p`, `/System/Library/ThermalMonitor/D331pAP-Info.plist`, `/System/Library/LaunchDaemons/com.apple.jetsamproperties.D331p.plist`, `/Library/Audio/Plug-Ins/HAL/VirtualAudio.plugin`, `/System/Library/Frameworks/CoreHaptics.framework`.

**Live USB syslog (12s, `-u 00008020-00121D563E32002E`, 38,974 lines):**
- `mediaanalysisd(AppleJPEG)[385]` decodes frames cleanly (`Decoding completed without errors`).
- `mediaanalysisd(Espresso)[385]` / `aned[1465]` emit `com.apple.appleneuralengine Code=6` errors (unrelated to `AppleJPEGDriver`).
- `assetsd(PhotoLibraryServices)[265]` emits `CSIndexErrorDomain Code=-1000` (Spotlight search indexing).
- No `audiomxd` / `hapticd` / `CMCapture` / `H10ISP` errors fired during the idle lock-screen window (those daemons were cold: `Cam(Cold) Mic(Cold)`).

**Live Photos thumbnail metadata (`/private/var/mobile/Media/PhotoData/Thumbnails`):**
- `thumbnailConfiguration` (`Dec 16 21:22`): `PLThumbnailManagerVersionKey = 31`, `PLThumbnailManagerThumbnailFormatKey = 5005`, `PLThumbnailManagerThumbnailFormatsKey = [5005, 4531, 3324, 3307]`.
- `3307.ithmb` (`16,358,144` B), `3324.ithmb` (`159,763,200` B), `4531.ithmb` (`144,972,544` B) were all rewritten on `Dec 19 05:41` (during hybrid `24B156` operation).
- In `24B156` `PhotoLibraryServicesCore`: `5005` = `AspectShort360`, `4531` = `AspectLong120_ASTC` (`11b4` = `AspectLong120_BC7`, `fab` = `FilledHalfScreen`).

**Existing `.ips` crashes (not root cause of media/thumbnails):**
- `Photos-2026-12-19-134731.ips`: `0x8BADF00D` 5s exit watchdog waiting on `GEOCountryConfiguration` → `geod` XPC (Track 1 `os_channel_init_ring`).
- `photoanalysisd-2026-12-19-135402.0003.ips`: `os_channel_init_ring` (`Metadata subtype unknown`, Track 1).
- `Camera-2026-12-18-124352.ips`: historical `22H390` stackshot.

### 2.2 Live Bundle vs. Updated `22H390` `D331p` Board-Assets Plan

- Deployed `work-d331pap-hybrid27/hybrid-bundle/hybrid-bundle.json`: `donorFileCount = 179`, `donorTotalBytes = 36,733,174`.
- Deployed `hybrid-overlay-manifest.json` keys: `agxBundles`, `bootRootfs`, `donorFileCount`, `donorFiles`, `donorTotalBytes`, `jetsamProperties`, `machoFix`, `mtlCompiler`, `schema`, `userlandRootfs`, `wirelessOverlay` — **`boardAssets` is absent.**
- Running `hybrid_board_assets.plan_board_assets(22H390, 24B156, "D331p")` after adding `System/Library/Audio/Tunings/IRs/{b}`:
  - `missingCount = 298`, `alreadyPresentCount = 0`, `totalMissingBytes = 24,011,950`
  - `audio`: **250** files (`7,093,715` B) — includes `Library/Audio/Tunings/D331p` (235 files: `Haptics/` 30 incl. `hapticengineconfig.plist`, `VAD/` 39, `AU/` 49, `Sidetone/` 2, `VPV7/` 115), `System/Library/Audio/Tunings/D331p` (1), **`System/Library/Audio/Tunings/IRs/D331p/d33_XTCIR_default.ir` (1, `2,404,942` B)**, `System/Library/PrivateFrameworks/MediaExperience.framework/D331p` (13 incl. `SystemSoundVibrationPatterns.plist`).
  - `camera`: **40** files (`16,667,704` B) — `CMCapture.framework/D331p` (`AVCaptureSession.plist`, `CameraSetup.plist`), `Isp/afpp/d331p/ispane.afpp` (9.45 MB), `ACTFramework.framework/D331p`, `MediaToolbox.framework/D331p`, `CMImaging.framework/g11p`, `Portrait.framework/g11p`, `AppleCVAPhoto.framework/Resources/g11p`, and 7 `VideoProcessors/*.bundle/g11p` (`DepthProcessorV1`, `DisparityV3`, `MattingV2`, `MetalFilter`, `SDOFRenderingV3`, `UB`, `VideoStabilizationV2`).
  - `platform`: **8** files (`250,531` B) — `EventTimingProfiles/D331p.{Default,Touch}.plist`, `ThermalMonitor/D331pAP-Info.plist`, `usr/share/kpep/a12.plist`, `PPM/BatteryModels/D331p`.
- Also verified `System/Library/Audio/Tunings/IRs/{D321,D331,D331p}` exist on `22H390` (`d32_XTCIR_default.ir`, `d33_XTCIR_default.ir`, `d33_XTCIR_default.ir`) and are missing on `24B156` (which ships `D421`/`D431`).
- Also noted (not added to `hybrid_board_assets.py`): `System/Library/PrivateFrameworks/PassKitUIFoundation.framework/PayLater-CardView.pipelinelib/pipelines.g11p` and `HardwareDiagnostics.framework/Diagnostics/D33_D331_D33p_D331p.bundle`.

### 2.3 Kernel ↔ Userland ABI Diff (`22H390` vs `24B156`)

#### Confirmed ABI Break: `IOSurfaceRootUserClient` `sel[27]` & `sel[28]` (`0x90` → `0xa0`)

Exhaustive diff of all 57 shared `IOExternalMethodDispatch2022` entries (`0..56`, stride `40` B) in `com.apple.iokit.IOSurface.__DATA_CONST` (`22H390 @ 0xdc04c0` vs `24B156 @ 0x1070520`):
- `sel[27]` (`set_bulk_attachments`): `22H390 = (si=0, bi=0x90, so=0, bo=0)` vs `24B156 = (si=0, bi=0xa0, so=0, bo=0)`. Restricted entry (`57+27=84` in `22H390`, `60+27=87` in `24B156`) shares the `sel[27]` handler pointer (`0x2ced06c` on `22H390`).
- `sel[28]` (`get_bulk_attachments`): `22H390 = (si=1, bi=0, so=0, bo=0x90)` vs `24B156 = (si=1, bi=0, so=0, bo=0xa0)`. Restricted entry (`85` in `22H390`) points to `deniedStub` (`0x2cedb0c`: `bti c; mov w0, #0x2e2; movk w0, #0xe000, lsl #16; ret` — `kIOReturnNotPermitted`).
- All other 55 shared entries (`0..26`, `29..56`, including `sel[31]`) have identical `(si, bi, so, bo)`.
- New `24B156` selectors `57..59` (`IOSurfaceTransaction`: `AppendTransaction`, `QueryTransactionList`, `PruneTransactionList`): only `sel[58]` (`0x1c3506424`) is called in `24B156` `IOSurface.framework`, and it returns the error cleanly on nonzero `IOConnectCallMethod`.
- Complete `setBulkAttachments` bit map comparison (`22H390 0x2cdbe8c` vs `24B156 0x2bf4408`):
  - Bits `0..17` (`0x3ffff`) occupy **identical** wire offsets `[0x00..0x65]` and `[0x68..0x73]` (internal struct shifted `+4`, wire layout unchanged; bit 12 uses `ldrh+ldrh` vs `ldr w`, same 4 bytes at `0x58..0x5b`).
  - Bits `18..21` are new in `24B156`: bit 18 (`0x66`, 1B), bit 19 (`0x74` 8B + `0x7c` 4B), bit 20 (`0x80`, 2B), bit 21 (`0x82`, 2B).
- `24B156` `IOSurface.framework` `sel[27]` caller (`0x1c3502c68` / `0x1c3502d28`) passes `bi = 0xa0`: `[0x00..0x83]` attachment bytes, `[0x88..0x8f]` length (`<= 0x84`, unused by `24B156` kernel), `[0x90..0x97]` `dirtyMask`, `[0x98..0x9b]` `surfaceID`.
- `22H390` `sel[27]` expects `bi = 0x90`: `[0x00..0x73]` attachment bytes, `[0x80..0x87]` `dirtyMask` (`0x3ffff` = reset-all), `[0x88..0x8b]` `surfaceID`.
- `IOSurface` `0xc68` serializer (`22H390 0x2ce17e4` vs `24B156 0x2bfa7c8`): identical `0xc68` size, plane stride `0x98`, header `[0x00..0x87]`, and tail `[0x88]` (`q0`).

#### Other Subsystems Audited (No Dispatch-Table Break Found)

| Kext / Framework | Evidence |
| --- | --- |
| `AppleJPEGDriver` | `sel[8]` changed `bi=0 -> 4` in `24B156`, but `AppleJPEG.framework` does **not** call `sel[8]` (earlier `0x257f9c8ac` hit was a TIFF `0x4d4d`/`0x2a`/`0x08` writer). Live `mediaanalysisd(AppleJPEG)` decodes without error. |
| `IOAudio2Family` | 16 entries (`stride=48`), identical `(si, bi, so, bo)`; 0 new ABI strings in `24B156`. |
| `AppleH10CameraInterface` | 94 entries (`stride=24`), identical `(si, bi, so, bo)`. |
| `AppleAVE2` | 10 entries (`stride=24` vs `40`), identical `(si, bi, so, bo)`. |
| `AppleM2ScalerCSCDriver` | 12 entries (`stride=48`), identical `(si, bi, so, bo)`. Note: `24B156` added `BorderFillColorCompressedFormats`, `IOSurfaceAcceleratorCapabilitiesOddLumaFillOptionForSubsampledFormats`, and `IOSurfaceAcceleratorCapabilitiesPrecisionScalingFactor` strings (not yet ruled in/out for thumbnails). |
| Haptics / Audio kext renames | `22H390` ships `AppleHapticsSupportCallan` + `AppleCS42L75Audio`; `24B156` ships `AppleHapticsSupportLEAP` + `AppleAOPHaptics` + `AppleCS42L77Audio`. `24B156` `AudioToolbox` matches `AppleHapticsSupport` prefix and reads `hapticengineconfig.plist` (identical 5 `Events` keys between `22H390 D331p` and `24B156 D421`). |
| `VirtualAudio.plugin` | `24B156` adds per-mode `.dspg` filenames (`_speaker_general.dspg`, `_mic_telephony.dspg`, etc.); `22H390 D331p/VAD/` has 39 files (no `.dspg`) vs `24B156 D421/VAD/` 49 files. Both keep `volume_only.dspg`. `24B156 D421` uses `VPV8` vs `22H390 D331p` `VPV7`. Runtime fallback behavior after deploying `D331p` tunings is unverified on hardware. |
| `CMCapture` / `MediaExperience` plists | `CMCapture` `AVCaptureSession.plist` (4 keys) and `CameraSetup.plist` (1 key) match top-level keys between `D331p` and `D421`. `MediaExperience` `D421` adds a few new dictionary keys in `CategoriesThatShareVolumes`, `CategoryMinimumVolumes`, `SystemSoundMaximumVolume`, `SystemSoundRingerSettings`, and `SystemSoundVibrationPatterns`. |

---

## 3. Changes Made (Track 2 Owned Files Only)

1. **`Sources/Liter8Core/Resolvers/Kernel/KernelHybridIOSurfaceResolver.swift`** (new)
   - Semantic discovery in `com.apple.iokit.IOSurface.__DATA_CONST` (strict uniqueness check, rejects missing/ambiguous/partial/mixed state).
   - Patches `sel[27].bi`, restricted `sel[84].bi`, and `sel[28].bo` (`0x90 -> 0xa0`; plain `UInt32` fields, zero PAC bits touched).
   - Leaves restricted `sel[85]` pointing to `kIOReturnNotPermitted` stub untouched.
   - Preserves `bti c` at `sel[27]+0` and `sel[28]+0`, redirecting `+4` to an 80-word (`320` B) trampoline in `com.apple.kernel.__TEXT_EXEC` (`headSlackWords = 2048`, `tailReserveWords = 1024`):
     - Words `[0..<33]` (`set_bulk`): checks `args->structureInput != NULL` and `structureInputSize == 0xa0`, zeroes `[sp+0x70..0x8f]`, copies `[0x00..0x73]`, clamps `dirtyMask & 0x3ffff`, copies `surfaceID` from `+0x98` to `+0x88`, calls `inner27`.
     - Words `[33..<80]` (`get_bulk`): checks `outBuf != NULL`, `outSize == 0xa0`, `scalarInput != NULL`, zeroes `0x90`-byte stack buffer, calls `inner28`, preserves error without touching `outBuf` on failure, otherwise copies `[0x00..0x73]`, zeroes `[0x74..0x9f]`, sets `*outSize = 0xa0`.
   - Every instruction word was round-trip verified via `otool -t -V` (catching and fixing `stp xzr, xzr, [sp, #0x70/#0x80]` encodings `0xA907_7FFF`/`0xA908_7FFF`).
2. **`Tests/Liter8CoreTests/KernelHybridIOSurfaceResolverTests.swift`** (new)
   - Synthetic Mach-O resolve/apply/idempotency tests (plain + chained pointers), negative guard tests (duplicate table, tampered denied stub, tampered `inner27`, tampered `sel[28]`, mixed state, corrupt cave), and exact `22H390` disjointness check against all 9 sibling hybrid resolvers.
3. **`scripts/hybrid_board_assets.py`**
   - Added `("audio", f"System/Library/Audio/Tunings/IRs/{b}")` to `asset_roots_for_board()`.
4. **`scripts/hybrid_rootfs.py`**
   - Added fail-closed `boardAssets` consistency validation in `verify_staged_bundle()` when `"boardAssets"` is present in `hybrid-overlay-manifest.json` (`missingCount`, `totalMissingBytes`, `categories`). Keeps `--board-assets` optional for callers that omit it.
5. **`Tests/test_hybrid_board_assets.py`**
   - Updated `audio` root count `3 -> 4` and asserted `System/Library/Audio/Tunings/IRs/D331p/sample.bin` is included.
6. **`Tests/test_hybrid_rootfs.py`**
   - Added `HybridBoardAssetsBundleVerificationTests` verifying `prepare_hybrid_bundle(..., board_assets_board="D331p")` + `verify_staged_bundle()` positive and negative (count/bytes/category tamper) cases.

---

## 4. Exact Wiring Snippets for Coordinator

### 4.1 `Sources/Liter8Core/Resolvers/Kernel/KernelPlanResolvers.swift`

In `KernelBootHybridSEPResolver.resolve(in:)` (after line 194 `+ KernelHybridPrivGrantResolver().resolve(in: image)`):
```swift
            + KernelHybridPrivGrantResolver().resolve(in: image)
            + KernelHybridIOSurfaceResolver().resolve(in: image)
```
This adds **85 records** to `boot-hybrid-sep` (e.g., `744 -> 829`, or `915` when combined with Track 4's 86-record `KernelHybridBatteryPackResolver`) and leaves `KernelBootWithSEPResolver` (`boot-sep`, 274 records on `22H390`) untouched.

### 4.2 Re-bundle with `D331p` Board Assets

`device/sshrd_hybrid_transplant.sh` already deploys all `donorFiles` entries unconditionally; no change is required there. Re-run `hybrid_rootfs.py prepare-bundle` with:
```bash
--board-assets D331p
```
to stage all 298 `22H390` `D331p`/`g11p` assets (`audio` 250 / `camera` 40 / `platform` 8 = `24,011,950` B) into `donor-overlay/` and record `boardAssets` in `hybrid-overlay-manifest.json`.

---

## 5. Verification Status

All checks run with direct exit-status inspection (no piped exit codes):

- `swift test -c release --scratch-path /tmp/liter8-build-track2 --filter KernelHybridIOSurfaceResolver` → **`rc=0`**, **3/3 passed (0 failed, 0 skipped) in 1.052s**:
  - `resolveApplyAndIdempotency`: synthetic Mach-O (plain + chained pointers), 85 records, `sel[27]`/`restr[84]`/`sel[28]` updated to `0xa0`, `restr[85]` kept `0x90`, `bti c` preserved, spot-checked `0xA907_7FFF`/`0xA908_7FFF`/`0x9240_458C`/`0x5280_1409`, re-resolve + apply idempotent.
  - `negativeGuards`: duplicate table, tampered denied stub, tampered `inner27`, tampered `sel[28]`, mixed state, and corrupt cave all fail closed.
  - `exact22H390Disjointness`: exact `22H390` kernelcache (`kernelcache.release.iPhone11,2_4_6`) resolves 85 records, applies & re-resolves idempotently, and has **zero byte overlap** against all 10 sibling hybrid resolvers (`Sysctl`, `IOMFB`, `HIDEvent`, `IOGPU`, `PrivGrant`, `AKS`, `Skywalk`, `PosixSpawn`, `CoreCapture`, `BatteryPack`).
- `python3 -m unittest -v Tests/test_hybrid_board_assets.py Tests/test_hybrid_rootfs.py` → **`rc=0`**, **15/15 passed (50.649s)**, including `IRs/D331p` inclusion (`audio` count 4) and `HybridBoardAssetsBundleVerificationTests` positive + negative (count/bytes/category tamper) checks.
- `python3 -m unittest -v Tests/hybrid-rootfs-tests.py` → **`rc=0`**, **35/35 passed (1.179s)**.
- `hybrid_board_assets.plan_board_assets(22H390, 24B156, "D331p")` → `missingCount = 298`, `alreadyPresentCount = 0`, `totalMissingBytes = 24,011,950` (`audio`: 250 / `7,093,715` B, `camera`: 40 / `16,667,704` B, `platform`: 8 / `250,531` B).
- **Not run / unverified:** `boot-sep` (274 records) was not re-run post-wiring because `KernelPlanResolvers.swift` was intentionally not edited by Track 2; no hardware boot/audio/haptic/camera/Photos test was performed (read-only device inspection only).

## 6. Hardware-Unverified Items & Discriminating Tests

1. **Audio & Haptics after deploying 298 `D331p` assets:** Check speaker/earpiece/mic capture and Taptic Engine feedback. Specifically watch `idevicesyslog -u 00008020-00121D563E32002E` for `VirtualAudio` errors about missing `.dspg` modes (`_speaker_general.dspg`, etc.) or `VPV7` vs `VPV8`, and `AudioToolbox`/`CoreHaptics` loading `hapticengineconfig.plist`.
2. **Camera after deploying 298 `D331p` assets + `IOSurface` bridge:** Open Camera app (rear + front), measure launch latency, verify preview renders, and watch `idevicesyslog` for `H10ISP` `0xE00002E3` (`kIOReturnNoPower`) or `CMImaging` refusing `g11p/pipelines.g11p` (vs `binaryArchive.g12p`).
3. **Photos thumbnails after wiring `KernelHybridIOSurfaceResolver`:** Test both existing thumbnails (`Dec 19 05:41` `.ithmb` caches) and a freshly imported/captured photo. If existing thumbnails stay green while new ones are clean, the `05:41` `.ithmb` caches were poisoned before `sel[27]/sel[28]` worked; if new thumbnails are also green with wrong resolution, capture live `Photos`/`assetsd`/`AGX` logs and investigate `AspectLong120_ASTC` (`4531`) / `AGXMetalA12` / `AppleM2ScalerCSCDriver` (`BorderFillColorCompressedFormats`, `OddLumaFillOptionForSubsampledFormats`).
