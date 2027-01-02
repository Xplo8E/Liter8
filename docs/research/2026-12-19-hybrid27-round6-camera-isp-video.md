# Hybrid iOS 27.2.1 (`24B156`) on `22H390` A12 (`iPhone11,6` / `d331pap`) — Round 6: Camera, ISP & Video

Date: 2026-12-19
Agent: `camera-isp-video`
Scope: Phase 1 live + binary root-cause research and architectural design for four symptoms on the Round 5 `1339`-record `boot-hybrid-sep` + `devicetree-normal-hybrid-sep` boot (with all `298` `D331p`/`g11p` board assets deployed):
- **(a)** Rear camera cannot switch lenses (1x wide -> 2x tele on `d331pap`)
- **(b)** Preview constantly flickers
- **(c)** Video recording freezes after ~1s and produces an unusable `.mov`
- **(d)** Advanced camera features (filters, Portrait, etc.) are disabled

Constraints respected: zero shared source edits, read-only device state (temporary probes deleted and verified `CLEAN`), temp DMG detached, no ECID/UDID/serial/GPS coordinates/credentials printed, no hardcoded runtime offsets.

---

## 1. Executive Summary

| Symptom | Confirmed Root Cause(s) | Status / Proposed Fix |
| --- | --- | --- |
| **(c) Video recording freezes / unusable `.mov`** *(P0, shared with `screen-recording-av` #28)* | **`AppleAVE2UserClient` kernel↔userland ABI break:** `24B156` `AppleAVE2-913.64.1` (`ave.videoencoder` AND **`AppleMCTF.bundle`**) sends `sel=1` (`AVE_UC_Open`) `bi=0x768` (`22H390`: `0x6e0`), `sel=4` `bi=0x12c10` (`22H390`: `0x2dff0`), `sel=5` `bi=0x12c20` (`22H390`: `0x2dff0`). Every HW encode open fails `AVE_UC_Open:177` with `0xe00002c2` (`kIOReturnBadArgument`) -> `-1001` -> `-12902` (`kVTParameterErr`). `HEVC` (Camera default, `HEVCPreferred: True`) hard-fails `AVAssetWriter` on frame 1 (`-11800 / -12902`, `size=0`); `H.264` falls back silently to SW. **Compounding causes:** `videocodecd` crashed (`SIGABRT`) in `IOGPUMetalTexture.cold.4` from `IOSurfaceShared` `map_shared_pair` skew (#30), and `IMG_0008.MOV` audio track has `274` identical 6-byte AAC silence frames (`audio-playback-capture`). | Pair unmodified `22H390` **`AppleVideoEncoder.bundle`** (via `l8hybrid27.c` redirect of virtual DSC `/System/Library/VideoCodecs/ave.videoencoder`, coordinated with #28) **and** **`AppleMCTF.bundle`** (new catch in this report — verify its load path & `dlopen` in Phase 2). Re-test live recording alongside #30 and audio fix. |
| **(b) Preview constantly flickers** *(P0, shared with #29 & #30)* | **Two confirmed cross-track `IOSurface` defects:** (1) `IOSurfaceShared` `map_shared_pair` stride skew (`fo 0x2cf4a90: mov w5, #0xb8 -> #0xd0`, #30) corrupts `shared[0x14]` (`isTiled`) -> `AGXMetalA12` returns `nil` `MTLTexture` (~10% failure rate), corrupts `shared[0x2c]` (`allowsPixelSizeCasting`) -> `IOGPUMetalTexture.cold.4` abort (`videocodecd-180538.ips`, `mediaanalysisd-181552.ips`), and skews `bulkAttachments` (`CleanAperture`, `YCbCrMatrix`); (2) missing `IOSurface` GPU fence/event entry points (`trap[10..12]` / `sel[57..59]`, #29) leave `backboardd` compositing animated/preview `IOSurface`s unsynchronized. | Land #30 (`KernelHybridIOSurfaceSharedResolver` `+1` record `76 -> 77`) and #29 (`KernelHybridIOSurfaceTransactionResolver`), then re-test Camera preview unlocked before modifying any Camera-specific stitcher/stabilizer path. |
| **(d) Advanced features (filters, Portrait) disabled** *(P1)* | **Incomplete `VideoProcessors` donor bundles:** `24B156` removed `DisparityV3.bundle` and `UB.bundle`, **yet `24B156` `CMCapture` still references both paths and `AppleCVAPhoto` still references `UB.bundle`**. `scripts/hybrid_board_assets.py:48-56,81-82` copied only the `g11p/` subdirectory, leaving **both bundles without `Info.plist`, `default.metallib`, and `_CodeSignature/`** on disk. Meanwhile all `10` `g11p` pipeline libraries **load cleanly** via `newPipelineLibraryWithFilePath:` (directory path), and MG capability flags are `1`. | Extend `scripts/hybrid_board_assets.py` to copy full `DisparityV3.bundle` and `UB.bundle` (preserving `24B156`'s own `Info.plist`/`default.metallib` on the other 5 bundles that `24B156` still ships). Verify live whether `D331p/AVCaptureSession.plist`'s absent `previewQualityAdjustedPhotoFilterRenderingSupported` gates live filters once unlocked. |
| **(a) Rear camera 1x -> 2x lens switching** *(Needs unlocked live trace post-#29/#30)* | Discovery & `D331p` config are **healthy**: `unique-model = D331pAP`, `MG[HWModelDescriptionForCamera] = D331pAP`, `camprobe2 disc` finds all 5 devices including `Back Dual Camera` (`virtual=1`, `switch=(2)`, `constit=(Wide, Tele)`, `14 formatsWithDepth`), and `synchronizedStreamsSwitchOverParameters` matches `D431` verbatim. Live capture (`camprobe2 cap`) hit `interruptionError:-16403` because the screen was locked (`UI(Lock)` / `bg:1`). Candidate deltas to verify unlocked: `DisparityV3`/`UB` incomplete bundles, #30 10% `nil` textures / `bulkAttachments` skew, `BWPreviewStitcherNodeCoreImageArchive` listing only `N104`/`D421`/`D431` (no `D331p`), and absent `synchronizedStreamsBaseZoomFactorOverrides` in `D331p/AVCaptureSession.plist`. | Do **not** patch `BWPreviewStitcherNode` or `AVCaptureSession.plist` speculatively. After #29, #30, and full `DisparityV3`/`UB` bundles land, run the unlocked 1x->2x `idevicesyslog` discriminating test in Section 7. |

---

## 2. Live Device Baseline & Ruled-Out Hypotheses

Boot verified over SSH port `2244`: `24B156` (iOS 27.2.1) userland on `22H390` kernel (`Darwin 24.6.0`), `1339`-record `boot-kernel.json`, `hybrid-overlay-manifest.json` confirming `boardAssets = {board: "D331p", gpu: "g11p", missingCount: 298, totalMissingBytes: 24011950}`.

- **Round 5 fix confirmed live:** `IODeviceTree:/product/unique-model = "D331pAP"`; `MG[HWModelDescriptionForCamera] = D331pAP`.
- **Hardware & drivers healthy:**
  - `AppleH10CamIn`: `FirmwareLoaded = Yes`, `ISPFirmwareLinkDate = "Apr 28 2026 - 23:43:43"`, `FrontCameraExpected = Yes`, `AppleH10PearlCam` attached, `AppleH10CamInUserClient` open.
  - `AppleAVE2Driver`: registered on `ave2` (`H264EncoderCanDo1080p60 = Yes`, `H264EncoderCanDo4k30 = Yes`, `H264EncoderCanDo422 = Yes`, `H264EncoderCanDo444 = Yes`, `HEVCEncoderCanDo4k30 = Yes`, `HEVCEncoderCanDo4k60 = Yes`). Note: `24B156` `AppleVideoEncoder/Info.plist` lists `CMDependencies.IORegistryRequiredKey = AVCEncoderChromaFormat / HEVCEncoderChromaFormat / GGMChromaFormat` (absent in `22H390`), though `mediaplaybackd` still invoked both `AVE_Plugin_AVC_CreateInstance` and `AVE_Plugin_HEVC_CreateInstance`.
  - `AppleM2ScalerCSCDriver` and `AppleJPEGDriver` (`2` cores) active.
- **`AVCaptureDeviceDiscoverySession` (`camprobe2 disc`, TCC granted `authVideo=3 authAudio=3`):**
  - `Back Camera` (`WideAngle`, pos=1, `48` formats, `minZ=1.00 maxZ=16.00`)
  - `Front Camera` (`WideAngle`, pos=2, `32` formats)
  - `Back Telephoto Camera` (`Telephoto`, pos=1, `48` formats)
  - `Back Dual Camera` (`Dual`, pos=1, `40` formats, `virtual=1`, `switch=(2)`, `constit=(Wide, Tele)`, `formatsWithDepth=14`)
  - `Front TrueDepth Camera` (`TrueDepth`, pos=2, `32` formats, `virtual=1`, `constit=(Wide)`, `formatsWithDepth=20`)
- **`MobileGestalt` camera capabilities (`camprobe2 mg`):**
  - `1`: `RearCameraCapability`, `CameraLiveEffectsCapability`, `DeviceSupportsPortraitIntensityAdjustments`, `DeviceSupportsPortraitLightEffectFilters`, `DeviceSupportsStudioLightPortraitPreview`, `RearFacingCamera60fpsVideoCaptureCapability`, `RearFacingCameraHFRCapability`, `RearFacingTelephotoCameraCapability`, `PipelinedStillImageProcessingCapability`, `DeviceSupportsCameraCaptureOnTouchDown`
  - `3`: `RearFacingCameraMaxVideoZoomFactor`
  - `100`: `RearFacingCameraStillDurationForBurst`
  - `0`: `DeviceSupportsLivePhotoAuto`, `DeviceSupportsSingleCameraPortrait`, `RearFacingCameraSuperWideCameraCapability`, `CameraHDR2Capability`
  - `(null)`: `DeviceSupportsDualCamera`, `CameraFlashCapability`, `camera-hdr-version`, `camera-max-burst-length`, `DeviceSupportsDeepFusion`, `DeviceSupportsSemanticStyle`, `DeviceSupportsPhotographicStyles`, `DeviceSupportsCinematicMode`, `DeviceSupportsStereoVideoCapture`
- **`g11p` Metal pipeline libraries ruled HEALTHY (`plprobe`):**
  - Testing `pipelines.g11p` with `newBinaryArchiveWithDescriptor:` failed with `MTLBinaryArchiveDomain Code=1` only because `pipelines.g11p` is **not** a `MTLBinaryArchive` — its magic is `4c 50 50 4d` (`"MPPL"`, Metal Pipeline Library), whereas `binaryArchive.g12p` is Mach-O `MH_MAGIC_64` (`cf fa ed fe 13 00 00 01 ...`).
  - Calling `-[MTLDevice newPipelineLibraryWithFilePath:error:]` on the **directory** (`.../g11p`, which appends `/pipelines.desc`) returned **`pl=OK err=nil` for all 10 libraries**: `CMImaging`, `Portrait`, `AppleCVAPhoto`, `DepthProcessorV1`, `DisparityV3`, `MattingV2`, `MetalFilter`, `SDOFRenderingV3`, `UB`, `VideoStabilizationV2`.
  - All 15 present `VideoProcessors/*.bundle/default.metallib` files returned `LOAD_OK`; `MetalFilter/binaryArchive.g12p` also opened cleanly (`err=nil`, though `g12p` lacks an `applegpu_g11p` slice).
- **Basic `VTPixelTransferSession` and `IOSurface` tests (`camprobe2 surf`, `mediaprobe`):**
  - Single-allocation `420f` (`planes=2 bpe=1 allowCast=0` -> `R8=0 RG8=0`), `420v` (`planes=2 bpe=1 allowCast=1` -> `R8=0 RG8=0`), `BGRA` (`planes=0 bpe=4 allowCast=0` -> `BGRA8=0`), `L008` (`planes=0 bpe=1 allowCast=0`).
  - All 6 basic `VTPixelTransferSessionTransferImage` formats (`420f->BGRA 1080p/thumb`, `420v->420f scale`, `420f->420f same/odd`, `BGRA->420f odd`) returned `st=0`. (These did not hit `slotIndex >= 1` skew strongly enough to trigger `.cold.4`.)
- **Environment note:** During SSH runs, `$JB/usr/bin/{ls,cat}` required `/rootfs/` prefix for system and `/private/var/mobile/{Media,Library/Logs}` paths (matching #25 item 13).

---

## 3. Root Cause for (c): `AppleAVE2UserClient` ABI Break (`AppleVideoEncoder` + `AppleMCTF`) & Compounding Failures

### 3.1 `AppleVideoEncoder` (`24B156` vs `22H390`) — Live & Disassembly Proof

Live `camprobe2 vt` and `mediaprobe` runs with `idevicesyslog` captured identical `AVE_UC_Open` failures in **both** `videocodecd[7986]` and `mediaplaybackd[515]`:

```
videocodecd(ave.videoencoder)[7986]: AVE : Compiled AppleAVE2-913.64.1 on Oct 13 2026 21:06:10
videocodecd(ave.videoencoder)[7986]: AVE ERR: AVE_UC_Open:177 ret == 0 | fail to open client 0x7e8b ... 0xe00002c2
videocodecd(ave.videoencoder)[7986]: AVE ERR: AVE_UC_Open Exit ... -1001
videocodecd(ave.videoencoder)[7986]: AVE ERR: AVE_Session_AVC_Create:6074 ... -1001
videocodecd(ave.videoencoder)[7986]: AVE ERR: AVE_Plugin_AVC_Finalize Exit ... -1001 -12902
```

- `camprobe2 vt`:
  - `H264-420f` / `H264-420v` (`1920x1080`): `UsingHW st=-12900 val=0`, `45/45` encoded (silent SW H.264 fallback despite `AVE_UC_Open` returning `0xe00002c2`).
  - `HEVC-420f` (`1920x1080`): `0/45` encoded, `45x status=-12902`, `Complete st=-12782`.
- `mediaprobe` `AVAssetWriter`:
  - `h264`: `startWriting=1`, `appended=60`, `finalStatus=2`, `size=35395` (after `mediaplaybackd` logged `AVE_UC_Open:177 ... 0xe00002c2` twice and fell back to SW).
  - `hevc`: `startWriting=1`, `pool returned NULL at frame 1`, `appended=1`, `finalStatus=3`, `AVFoundationErrorDomain -11800 / NSOSStatusErrorDomain -12902`, `size=0` (after `mediaplaybackd` logged `AVE_Plugin_HEVC_CreateInstance` -> `AVE_UC_Open:177 ... 0xe00002c2` three times; `HEVC` has no SW fallback).

Disassembly of all `IOConnectCallStructMethod` / `IOConnectCallAsyncMethod` sites in `AppleVideoEncoder` (`22H390`: `1,543,184` B vs `24B156`: `2,792,128` B) and `AppleAVE2` kernel dispatch tables (`22H390` stride `24` @ `dc+0x6148` vs `24B156` stride `40` @ `dc+0xa640`):

| Selector | Role (per #28) | `22H390` (`AppleVideoEncoder` / kext) | `24B156` (`AppleVideoEncoder` / kext) |
| --- | --- | --- | --- |
| `sel[1]` | `AVE_UC_Open` | `bi=0x6e0` (`0xccc50`), `bo=0x28` (`0xcce3c`) | `bi=0x768` (`0x1c78dc`), `bo=0x38` (per #28) |
| `sel[2]` | `AVE_UC_Close` | `bi=0x28` (`0xccfd4`) | `bi=0x28` (`0x1c7e14`) |
| `sel[3]` | Async notify | `si=0, bi=0x8` (async, `0xcd3a0`) | `si=0, bi=0x8` (async, `0x1c83a0`) |
| `sel[4]` | `IO_Prepare` | **`bi=0x2dff0`** (`0xcd760..0xcd764`) | **`bi=0x12c10`** (`0x1c8918..0x1c891c`) |
| `sel[5]` | `IO_Start` | **`bi=0x2dff0`** (`0xcdaf8..0xcdafc`) | **`bi=0x12c20`** (`0x1c8e68..0x1c8e6c`) |
| `sel[6,7,8,10]` | control | `bi=0x30` | `bi=0x30` |

### 3.2 New Catch: `AppleMCTF.bundle` Has the Exact Same `AppleAVE2UserClient` Break

`AppleMCTF.bundle` (Motion-Compensated Temporal Filtering, used in Camera video pipeline) also opens `AppleAVE2Driver` directly. Disassembly of `IOConnectCallStructMethod` sites in `22H390` (`662,704` B) vs `24B156` (`991,056` B):

| Selector | `22H390` `AppleMCTF` | `24B156` `AppleMCTF` |
| --- | --- | --- |
| `sel[1]` (`AVE_UC_Open`) | **`bi=0x6e0`** (`0x405b8`) | **`bi=0x768`** (`0x650f0`) |
| `sel[2]` | `bi=0x28` (`0x4093c`) | `bi=0x28` (`0x65628`) |
| `sel[5]` | **`bi=0x2dff0`** (`0x410c8..0x410cc`) | **`bi=0x12c20`** (`0x6612c..0x66130`) |
| `sel[6,7,8]` | `bi=0x30` | `bi=0x30` |

Both `22H390` `AppleVideoEncoder` and `22H390` `AppleMCTF` link identical dependencies (`Foundation`, `CoreFoundation`, `CoreMedia`, `CoreVideo`, `CMCaptureCore`, `IOKit`, `IOSurface`, `VideoToolbox`, `libobjc`, `libc++`, `libSystem`), and `CMCaptureCore.framework` is still present in `24B156`.

`AppleVideoEncoder` `CMClassImplementations` comparison:
- Identical `CMClassImplementationID`, `CMClassImplementationVersion = 1`, `CMClassID`, and factory functions for `ave.avc` (`AVE_Plugin_AVC_CreateInstance`), `ave.hevc` (`AVE_Plugin_HEVC_CreateInstance`), and `motionestimationprocessor.ave` (`22H390`: `AVE_VT_OF_CreateInstance`, `24B156`: `AVE_Plugin_OF_CreateInstance`). Both allocate a `0x80`-byte `VTVideoEncoder` function table via `VTVideoEncoderGetClassID` + `CMDerivedObjectCreate`.
- `24B156` adds `videodeghostingprocessor.ave` (`GGM`, absent on A12) and `AVE_Plugin_*_SetCallback` exports.
- Per #28 (live `dlopen` check), `22H390` `AppleVideoEncoder` resolves all symbols cleanly on `24B156` with **0 missing symbols**, and `24B156` `VideoToolbox` loads virtual DSC path `/System/Library/VideoCodecs/ave.videoencoder` rather than the on-disk `.bundle`.

### 3.3 Forensic Analysis of `IMG_0008.MOV` & `videocodecd-2026-12-19-180538.ips`

1. **`/rootfs/private/var/mobile/Media/DCIM/100APPLE/IMG_0008.MOV` (`Dec 19 17:49`, `213,899` B):**
   - `ftyp = qt  `, `mvhd`: `timescale=600 duration=39` (**`0.065s`**); both `tkhd` track durations are also `39` (`0.065s`), while `mdhd` durations are `3786/600 = 6.310s` (video) and `280576/44100 = 6.362s` (audio).
   - Video track (`avc1` High Profile `profile_idc=100`, `level_idc=40`, `1920x1080`): **only 2 encoded samples** (`141,247` B IDR at offset `426`, `61,204` B P-frame at offset `141,673`); `stts = [(1, 20), (1, 3766)]` — frame 2 was held frozen for `6.277s`! (No GPS coordinates reproduced here.)
   - Audio track (`mp4a`, `44100` Hz): **`274` samples, all 6 bytes each** (`unique sizes: [6]`), repeating `21000340681c` (pure AAC silence), matching Track `audio-playback-capture`.
2. **`videocodecd-2026-12-19-180538.ips` & `mediaanalysisd-2026-12-19-181552.ips` (`SIGABRT`, `launchctl` last exit `-6`):**
   - Identical crashing tail:
     `MTLReportFailure` <- `-[IOGPUMetalTexture initWithDevice:descriptor:iosurface:plane:field:args:argsSize:].cold.4` (`IOGPU +0x2a544` / `+0x8454`) <- `AGXMetalA12 +0x40e46c` <- `CVMTLTextureCreate` <- `CVMetalTextureCacheCreateTextureFromImage` <- `vtMetalTransferSessionTransferImageCommonSync` (`videocodecd`) / `CMPhoto _convertAndScalePixelBuffer` (`mediaanalysisd`).
   - Disassembly of `24B156` `IOGPU` (`0x20d73d094..0x20d73d0b0 -> 0x20d73d450 -> 0x20d75f520`, `cold.4`) proves this branch is **strictly**:
     - `if (!IOSurfaceAllowsPixelSizeCasting(surface) && pixelFormatBytesPerPixel != IOSurfaceGetBytesPerElement(surface))` (where `IOSurfaceAllowsPixelSizeCasting` reads `ldrb w0, [shared + 0x2c]` at `0x1c35054d4`), logging `"Pixel format bytes per pixel doesn't match IOSurface bytes per pixel (size casting disallowed by this IOSurface)"`.
     - **Correction to #25 item 1 (aligned with #30):** `AGXMetalA12`'s `argsSize = 0x68` (`0x40e444`) is **not** the cause of `.cold.4`.
   - Note also: `IMG_0008.MOV` occurred at `17:49`, while `videocodecd-180538.ips` occurred at `18:05`; whether Camera's 2-frame freeze in `IMG_0008.MOV` came directly from `AVE_UC_Open` failure + SW fallback stall, a `videocodecd` crash, or audio-sync blocking must be re-verified live once `AppleVideoEncoder`+`AppleMCTF`, #30, and audio are fixed.

---

## 4. Root Cause for (b): Preview Flicker

No separate camera-ISP fault was observed, and **two confirmed cross-track `IOSurface` defects** directly strike Camera preview:

1. **`IOSurfaceShared` `map_shared_pair` stride skew (`#30`):** `22H390` `com.apple.iokit.IOSurface` `fo 0x2cf4a90` still uses `mov w5, #0xb8` instead of `#0xd0` (unlike `alloc_shared_pair` `fo 0x2cea680`). For `slotIndex >= 1`, `IOSurfaceClient->shared` shifts `-0x18 * slotIndex`, corrupting:
   - `shared[0x14]` (`isTiled`) -> `AGXMetalA12` `0x40e3cc..0x40e3d0` returns `nil` `MTLTexture` (~10% of surfaces live in #30), causing dropped/blank/corrupted preview frames and `videocodecd` / `mediaanalysisd` / `PosterBoard` aborts;
   - `shared[0x2c]` (`allowsPixelSizeCasting`) -> `IOGPUMetalTexture.cold.4` aborts;
   - `bulkAttachments` (`CleanAperture`, `YCbCrMatrix`, primaries, transfer function).
2. **Missing `IOSurface` GPU fence/event entry points (`#29`):** `22H390` lacks `trap[10..12]` / `sel[57..59]` (`SignalEvent`, `AppendTransaction`, `QueryTransactionList`, `PruneTransactionList`), so `QuartzCore` producers drop completion fences and `backboardd` composites animated/live-preview `IOSurface`s unsynchronized.

**Note:** `CMCapture` `BWPreviewStitcherNodeCoreImageArchive` references only `N104`, `D421`, `D431` (not `D331p`). Do not alter stitcher code speculatively — re-test Camera preview unlocked once #29 and #30 boot.

---

## 5. Root Cause for (d): Advanced Camera Features (Filters, Portrait) Disabled

1. **Confirmed defect — Incomplete `DisparityV3.bundle` and `UB.bundle` in `scripts/hybrid_board_assets.py`:**
   - `24B156` removed `/System/Library/VideoProcessors/DisparityV3.bundle` and `/System/Library/VideoProcessors/UB.bundle`.
   - Yet `24B156` `CMCapture` (`dyld_shared_cache_arm64e.13`) **still references both** `/System/Library/VideoProcessors/DisparityV3.bundle` and `/System/Library/VideoProcessors/UB.bundle`, and `24B156` `AppleCVAPhoto` (`dyld_shared_cache_arm64e.48`) **still references** `/System/Library/VideoProcessors/UB.bundle`.
   - Because `scripts/hybrid_board_assets.py:48-56,81-82` stages only `System/Library/VideoProcessors/{bundle}/g11p`, **live inspection confirmed both bundles lack `Info.plist`, `default.metallib`, and `_CodeSignature/`:**
     - `DisparityV3.bundle` on device: `[g11p]` only (missing `22H390` `Info.plist` `814` B and `default.metallib` `155,084` B).
     - `UB.bundle` on device: `[g11p]` only (missing `22H390` `Info.plist` `745` B and `default.metallib` `1,377,516` B).
   - Compare the other 5 bundles (`DepthProcessorV1`, `MattingV2`, `MetalFilter`, `SDOFRenderingV3`, `VideoStabilizationV2`), which `24B156` still ships with `Info.plist` + `default.metallib` (all `LOAD_OK`). Those must **keep** `24B156`'s top-level files while receiving `g11p/`.
2. **Confirmed plist deltas (`D331p/AVCaptureSession.plist` vs `D431/AVCaptureSession.plist`) — secondary, verify live before changing:**
   - `D331p` omits `previewQualityAdjustedPhotoFilterRenderingSupported: True` on `Back Dual Camera` and `Front TrueDepth Camera` (present on `D431` and referenced in `24B156` `AVFCapture` & `CMCapture`).
   - `D331p` `AVCaptureDeviceCommonSettings` omits `SemanticRenderingVersion`, `livePhotoVitalityScoringSupported`, and `objectDetectionSupported` (do **not** copy `D431` values blindly — verify A12/iOS 27 `CameraUI` gating and ANE dependency from #25 item 2).
   - Note also: `MetalFilter.bundle/g11p`, `Portrait.framework/g11p`, `SDOFRenderingV3.bundle/g11p`, and `AppleCVAPhoto/Resources/g11p` all passed `newPipelineLibraryWithFilePath:`. Whether `24B156` `CMCapture`/`CMImaging` also tries to open `binaryArchive.g12p` and silently skips/fails on `applegpu_g11p` requires an unlocked `idevicesyslog` trace once `DisparityV3`/`UB` are complete.

---

## 6. Analysis of (a): Rear Camera Lens Switching (1x Wide -> 2x Tele)

- `camprobe2 disc` proves `Back Dual Camera` (`virtual=1`, `switch=(2)`, `constit=(Wide, Tele)`, `14 formatsWithDepth`) and `Back Telephoto Camera` are properly constructed by `cameracaptured`.
- `D331p/AVCaptureSession.plist` `Back Dual Camera` `synchronizedStreamsSwitchOverParameters` matches `D431` verbatim (`minFocusDistanceChange=15, wideToTeleFocusDistance=55, teleToWideFocusDistance=50, gainHysteresisLag=1.3, minLuxLevelChange=2.0, parallaxMitigationRampDuration=6`).
- **What remains unverified on live frames:** `camprobe2 cap` could not start the ISP because the device was locked (`UI(Lock)`, `bg:1`, `interruptionError:-16403`).
- Candidate causes to check in the unlocked trace (do not patch speculatively):
  1. Missing `DisparityV3.bundle`/`UB.bundle` `Info.plist` + `default.metallib` breaking dual-camera synchronized stream/depth initialization;
  2. #30 `IOSurfaceShared` skew (`nil` Metal textures + skewed `bulkAttachments`) and #29 missing GPU fences;
  3. `CMCapture` `BWPreviewStitcherNodeCoreImageArchive` listing only `N104`, `D421`, `D431` (no `D331p`) and `D331p` lacking `synchronizedStreamsBaseZoomFactorOverrides`;
  4. `MG[DeviceSupportsDualCamera] = (null)` (check whether `24B156` `CameraUI` queries it directly).

---

## 7. Proposed Architectural Fix & Phase 2 Ownership

1. **Kernel fixes (owned by sibling tracks; prerequisite for Camera preview/recording/crash stability):**
   - **#30 (`thumbnails-iosurface-img`):** `KernelHybridIOSurfaceSharedResolver` `+1` record (`map_shared_pair` `fo 0x2cf4a90: 0xb8 -> 0xd0`). Eliminates `videocodecd`/`mediaanalysisd` `IOGPUMetalTexture.cold.4` aborts, `10%` `nil` textures, and skewed `CleanAperture`/`YCbCr`.
   - **#29 (`ui-compositor-flicker`):** `KernelHybridIOSurfaceTransactionResolver` (`trap[10..12]` / `sel[57..59]`). Restores GPU fence synchronization between Camera/Metal producers and `backboardd`.
2. **Hardware video encoder & MCTF pairing (coordinate with `screen-recording-av` #28; zero kernel trampoline):**
   - Do **not** write a kernel trampoline for `188 KB` (`0x2dff0`) `IO_Prepare`/`IO_Start` structs.
   - Stage unmodified `22H390` **`AppleVideoEncoder.bundle`** (`donor-overlay/System/Library/Video/Plug-Ins/AppleVideoEncoder.bundle`) and redirect virtual DSC `/System/Library/VideoCodecs/ave.videoencoder` via marker-gated `l8hybrid27.c` interpose (with `AVEEncoderRegister` signature check, `videocodecd` sandbox check, and stock fallback — per #28).
   - **Additionally audit & stage `22H390` `AppleMCTF.bundle`** (`System/Library/Video/Plug-Ins/AppleMCTF.bundle`): first verify in Phase 2 whether `24B156` loads `AppleMCTF.bundle` from disk or via a virtual DSC path, confirm `dlopen` resolves 0 missing symbols, and check `CMClassImplementations` vtable parity (same pattern as `AppleVideoEncoder.bundle`).
   - Files: `scripts/hybrid_rootfs.py`, `device/hybrid27fix/l8hybrid27.c`, `device/hybrid27fix/build.sh`, `device/hybrid27fix/README.md`, `Tests/l8hybrid27-tests.py`, `Tests/test_hybrid_rootfs.py`.
   - Keep `videocodecd`, `mediaplaybackd`, `replayd`, `cameracaptured`, `applecamerad`, and `Camera` unaffected by `app-env-compat-capcut` (#24) whitelist scoping.
3. **Complete missing `VideoProcessors` donor bundles (Camera-track owned):**
   - In `scripts/hybrid_board_assets.py`, split `_VIDEO_PROCESSOR_BUNDLES` into:
     - full-bundle roots when absent on target (`DisparityV3.bundle`, `UB.bundle` — copy `Info.plist`, `default.metallib`, `_CodeSignature/`, and `{g}/`, preserving the fail-closed check that refuses to shadow existing target files);
     - `{g}/`-only roots for the 5 bundles still shipped by `24B156` (`DepthProcessorV1`, `MattingV2`, `MetalFilter`, `SDOFRenderingV3`, `VideoStabilizationV2`).
   - Files: `scripts/hybrid_board_assets.py`, `Tests/test_hybrid_board_assets.py`, `Tests/test_hybrid_rootfs.py` (coordinate shared `test_hybrid_rootfs.py` edits with #28).
   - Requires re-bundling `--board-assets D331p` and rootfs asset deploy.
4. **Cross-dependency on `audio-playback-capture`:**
   - Re-test Camera video recording audio track (`IMG_0008.MOV` had 274 x 6-byte silence frames) once `audiomxd` / `VirtualAudio` capture is restored.

### Smallest Discriminating Tests After Phase 2 Lands (Unlocked Device)

1. **`mediaprobe` + `camprobe2 vt`:** `AVE_UC_Open` succeeds (`0x0`, no `0xe00002c2`), `UsingHW = 1`, `AVAssetWriter` H.264 and HEVC both reach `finalStatus=2` with non-zero frames and no `videocodecd` crash.
2. **Unlocked `Camera.app` + `idevicesyslog`:**
   - **(a) 1x -> 2x lens switch:** confirm `Back Dual Camera` transitions `activePrimaryConstituentDevice` from `Wide` to `Tele` (and check for `BWPreviewStitcherNode` / `NondisruptiveSwitchOver` errors).
   - **(b) Preview flicker:** verify steady frames with zero `nil` texture / `IOSurfaceQueryTransactionList` faults.
   - **(c) Video recording:** record 5s at 1080p30 HEVC and H.264; verify `mvhd`/`tkhd` duration matches `mdhd`, >100 video frames, non-silent audio track, and zero `videocodecd` `.ips`.
   - **(d) Filters & Portrait:** verify `DisparityV3.bundle` and `UB.bundle` load with zero `NSBundle`/`MTL` errors, and check whether live filters/Portrait re-enable (if filters remain hidden, test `previewQualityAdjustedPhotoFilterRenderingSupported` on `D331p` `AVCaptureSession.plist` and check `CameraUI` gating).

---

## 8. Cross-Track Dependencies & Corrections

- **`screen-recording-av` (#28):** 100% shared P0 `AppleAVE2UserClient` root cause. Added new finding that **`AppleMCTF.bundle`** (`sel=1: 0x6e0 vs 0x768`, `sel=5: 0x2dff0 vs 0x12c20`) shares the exact same ABI break and must be paired alongside `AppleVideoEncoder.bundle`.
- **`thumbnails-iosurface-img` (#30):** Confirmed identical `IOGPU` `.cold.4` disassembly (`IOSurfaceAllowsPixelSizeCasting`, `shared + 0x2c`) explaining `videocodecd-180538.ips` and `mediaanalysisd-181552.ips`, and `10%` `nil` textures driving preview flicker.
- **`ui-compositor-flicker` (#29):** Missing `IOSurface` `trap[10..12]` / `sel[57..59]` directly contributes to unsynchronized Camera preview flicker.
- **`audio-playback-capture`:** `IMG_0008.MOV` audio track contains 274 identical 6-byte AAC silence packets; Camera video+audio recording needs Track audio fix verified end-to-end.
- **`proactive-system-audit` (#25):** Disassembly proves `argsSize = 0x68` (`AGXMetalA12+0x40e444`) is **not** the cause of `IOGPUMetalTexture.cold.4` (corroborating #30). Also note #25 item 2 (ANE/Espresso failure) may affect `ARSISemanticSegmentation` / advanced Portrait/Smart Camera paths if still broken after `DisparityV3`/`UB`.
- **`app-env-compat-capcut` (#24):** Preserve `add_hybrid27` coverage for `videocodecd`, `mediaplaybackd`, `replayd`, and (if needed) `cameracaptured`.
