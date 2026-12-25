# Hybrid iOS 27.2.1 (`24B156`) on `22H390` A12 (`iPhone11,6` / `d331pap`) — Round 7: Dual Camera, Zoom & Advanced Features

Date: 2026-12-19
Agent: `camera-dual-features`
Scope: Phase 1 read-only live SSH (port `2252`) + binary investigation of why Camera.app does not recognize both rear cameras (no 1x/2x switch, no zoom in/out) and disables advanced features (filters, Portrait, etc.) on the `2,051`-record `boot-hybrid-sep` + `normal-hybrid-sep` build.

Constraints respected: zero source edits, zero device mutations, `24B156` cryptex DMG cleanly detached, `iproxy 2252` terminated, no ECID/serial/UDID/tickets/pairing/credentials printed, no hardcoded runtime offsets proposed.

---

## 1. Executive Summary

| Finding | Primary Evidence | Impact |
| --- | --- | --- |
| **RC-1 (P0 — Confirmed Root Cause): `24B156` dropped all A12 models (`D321`, `D331`, `D331p`, `N841`) from `AVFCapture` & `CMCapture` static capability tables** | Both `AVFCapture.framework` (`0x1ae114e58`, table `0x1e112c018`, `41` entries) and `CMCapture.framework` (`0x1b0dda538`, table `0x1e11e6df0`, `41` entries) start at `N104` / `D421-D431` / `D79` and omit `D321`/`D331`/`D331p`/`N841`. When `FigCaptureGetModelSpecificName()` returns `"D331p"`, both hit `b.eq` and return **empty dictionaries** (`0`/`NO`/`NaN`/`nil`). | Drops **all `177` `AVGQ*` keys** in `AVFCapture` (and **all `138` `CMGQ*` keys** in `CMCapture`), incl. `DeviceSupportsBravoCamera`, `DeviceSupportsBravoPortrait`, `RearFacingTelephotoCameraCapability`, `CameraLiveEffectsCapability`, `WideCameraToTelephotoCameraRelativeZoomFactor`, `AggregateDevicePhotoZoomFactor`, `AggregateDeviceVideoZoomFactor`, `RearFacingCameraMaxPhotoZoomFactor`, `PortraitLightEffectFilters`, `PortraitIntensityAdjustments`, `StudioLightPortraitPreview`, `StageLightPortraitPreview`, `CameraFlashCapability`, `CameraHDRVersion`, `CameraMaxBurstLength`, `LivePhotoAuto`, `HEVCEncodingCapability`, `PanoramaCameraCapability`, etc. Explains missing 1x/2x switch, zoom, filters, Portrait, and core-only Camera UI in one root cause. |
| **RC-2 (P0/P1 — Cross-track ANE blocker, confirmed by `@ane-espresso-arkit` #25)** | `CMCapture` directly links `ANEServices.framework` (`ANEServicesDeviceOpen`) and loads `/System/Library/ImagingNetworks/`; `Portrait.framework` also loads `/System/Library/ImagingNetworks/` (`personsemantics`, `PTEspressoGenericExecutor`). `24B156` ships `0` open `H11ANEInUserClient` (ABI break) and lacks raw `.weights` for all `9` non-`deep_fusion` `H11` `ImagingNetworks` models (`64.7 MiB` in `22H390`). | Secondary blocker for ANE-backed Portrait/segmentation/SmartCam once RC-1 restores capability flags. |
| **Secondary deltas to re-test live AFTER RC-1 + ANE (do NOT patch speculatively)** | (1) `D331p/AVCaptureSession.plist` omits `previewQualityAdjustedPhotoFilterRenderingSupported` and `synchronizedStreamsBaseZoomFactorOverrides` (present on `D431`); (2) `CMCapture` `0x1b0e00430` branches on `N104`/`D42`/`D43` and `BWPreviewStitcherNodeCoreImageArchive` lists only `N104`/`D421`/`D431`; (3) `CameraUI` `0x1bf699838` maps `35` models `iPhone12,1..iPhone19,4` (default `35` for `iPhone11,6`, 9 callers); (4) `DisparityV3.bundle`, `UB.bundle`, `AppleMCTF.bundle`, `AppleVideoEncoder.bundle` are live with `mobile:staff` ownership (world-readable `0644`/`0755`); (5) `l8hybrid27.c` redirects virtual DSC `ave.videoencoder` only (`VideoToolbox` loads `/System/Library/Video/Plug-Ins` directly — verify `AppleMCTF.bundle` loads cleanly). | Re-test on unlocked device after RC-1 lands; do not copy `D431` values onto `D331p` without measuring `22H390`. |

---

## 2. Live Device Baseline (Verified Healthy)

- **Camera hardware discovery (`com.apple.cameracapture.volatile.plist`, `Dec 19 19:53`):**
  - `CaptureSourceInfo.DeviceModel = "D331p"`, `InterpreterBuildDate = "Oct 13 2026 21:12:50"`.
  - All `8` sources present, including:
    - `Source[0]`: `Back Camera` (`built-in_video:0`, `DeviceType=2`, `24` formats, `FocalLength=4.25`, `f/1.8`).
    - `Source[1]`: `Back Telephoto Camera` (`built-in_video:2`, `DeviceType=2`, `24` formats, `f/2.4`).
    - `Source[2]`: **`Back Dual Camera`** (`built-in_video:3`, `DeviceType=4`, `20` formats, `SynchronizedStreamUniqueIDs=['built-in_video:0','built-in_video:2']`, `BravoSwitchOverVideoZoomFactors=[2.0]`, `VideoZoomFactorsForDepthDataDelivery=[2.0]`, `StillImageDepthDataType=1`, `ConstituentPhotoCalibrationData=True`, `PortraitEffectsMatteMainImageDownscalingFactor=2`, `SynchronizedStreamsSwitchOverParameters` intact).
    - `Source[3]`: `Front Camera`, `Source[4]`: `Front Infrared Camera`, `Source[5]`: `Front TrueDepth Camera` (`16` formats, `StillImageDepthDataType=3`), `Source[6]`: `Front Metadata Camera`, `Source[7]`: `Microphone`.
- **Live VideoProcessors & plug-ins on disk:**
  - `scripts/hybrid_board_assets.py` already includes `_FULL_VIDEO_PROCESSOR_BUNDLES = ("DisparityV3.bundle", "UB.bundle")`.
  - Both `/System/Library/VideoProcessors/DisparityV3.bundle` and `UB.bundle` are present live with `Info.plist`, `default.metallib`, `_CodeSignature/CodeResources`, and `g11p/{functions,pipelines.desc,pipelines.g11p}` (Round 6 gap is already deployed on device; note ownership is `mobile:staff`, and `hybrid-overlay-manifest.json` at `16:19` predates the `19:34–19:36` deploy).
  - `/System/Library/Video/Plug-Ins/{AppleVideoEncoder.bundle,AppleMCTF.bundle}` are also present (`mobile:staff`).
- **Daemons & prefs:** `cameracaptured[70]`, `videocodecd[415]`, `aned[781]` running. `boot2051_syslog.txt` shows zero `ModelSpecific` / `FigCaptureSourceBackingsProvider` errors. `com.apple.cameracapture.plist` (`22:13`) records Control Center video-effects unavailable reasons (`portraiteffect-unavailablereasons=6`, `centerstage-unavailablereasons=5`, `studiolighting-unavailablereasons=1`). `com.apple.camera.plist` (`22:13`) shows `CAMUserPreferencePortraitModeRearDevice=2`, `CAMUserPreferenceCaptureDevice=1`.
- **MobileGestalt (`live_mg.plist`, `Dec 19 05:40`):** `CacheExtra` has `HWModelStr='D331pAP'`, `ProductType='iPhone11,6'`, `HardwarePlatform='t8020'`, and no `HWModelDescriptionFor*` entries (which read `IODeviceTree:/product/unique-model` directly).

---

## 3. Root Cause Proof (RC-1): Dropped A12 Entries in `AVFCapture` & `CMCapture`

### 3.1 `AVFCapture.framework` (`dyld_shared_cache_arm64e.11` + `.25.dylddata`)
- `dispatch_once` initializer `0x1ae1143f8` (block at `0x1e5272f40`) calls `_FigCaptureGetModelSpecificName()` (`0x1b01432d0` -> `"D331p"`) and invokes `0x1ae114e58(modelName, boolDict, intDict, floatDict, strDict)` (`0x1ae114450..0x1ae114464`).
- `0x1ae114e58` loops `w28 = 0x29` (`41`) times over table `0x1e112c018` (`fo 0x104c018` in `.25.dylddata`, stride `16`: `{ const char *dashSeparatedModels; const Caps *caps; }`), splitting names on `"-"`:
  - `[0] N104` -> `0x1e112f4a8`
  - `[1] D421-D431` -> `0x1e1132cb8`
  - `[2] D79` -> `0x1e1131b78`
  - `[3..25]` `D52g-D53g` .. `V68`, `[26..40]` `J417..J738`
  - **`D321`, `D331`, `D331p`, `N841` are completely absent.**
- When no entry matches, `0x1ae114ee0: b.eq 0x1ae1169cc` exits immediately, skipping all **`177`** `setObject:forKey:` calls populating `AVGQ*` into `0x1ee7341a8` (bool) / `0x1ee7341a0` (int) / `0x1ee734198` (float) / `0x1ee734190` (string).
- **Why `DYLD_INTERPOSE` alone fails:** `AVFCapture` exports `_AVGestaltGet{Bool,Int,Float,String}Answer*` (`0x1ae1172a8`, etc.), **but makes `95` internal direct `bl` calls to them** (`GetBool`: `84`, `GetInt`: `3`, `GetIntDef`: `4`, `GetFloat`: `2`, `GetFloatDef`: `1`, `GetStrDef`: `1`). Direct intra-image `bl` bypasses `DYLD_INTERPOSE`.
- `AVFCapture` has **no** `BringupDefaultOverrides.plist` fallback.

### 3.2 `CMCapture.framework` (`dyld_shared_cache_arm64e.13` + `.25.dylddata`)
- `dispatch_once` initializer `0x1b0edc408` (block at `0x1e5593ba0`) calls `_FigCaptureGetModelSpecificName()` (`0x1b0a75cb4` -> `"D331p"`) and tail-calls `0x1b0dda538(modelName, boolDict, intDict, floatDict, strDict)`.
- `0x1b0dda538` loops `w28 = 0x29` (`41`) times over the matching `41`-entry table `0x1e11e6df0` (`fo 0x1106df0` in `.25.dylddata`, same model list `[0] N104`, `[1] D421-D431`, ..., `[40] J707..J738` — **no `D321`/`D331`/`D331p`/`N841`**).
- When no entry matches, `0x1b0dda5c0: b.eq 0x1b0dddbb4` returns immediately, skipping all **`138`** `CMGQ*` keys.
- `CMCapture` lookup helper `0x1b0f2f784` -> `0x1b0f2f974` does natively call `0x1b0a75da4("BringupDefaultOverrides.plist")` and read key `"AVFCaptureBringupDefaultOverrides"` (no internal-install gate), which explains why `CMCapture` has a built-in override plist path while `AVFCapture` does not.

### 3.3 Struct Layout & `D421-D431` vs `N104` Comparison (Do NOT Reuse `D421-D431` Blindly!)
- Each table entry points to a `0x228`-byte struct in `.25.dylddata`. Comparing `AVFCapture` vs `CMCapture` for both `N104` and `D421-D431`: **548/552 bytes are identical**; only `+0x220..0x223` differs (a string pointer: `0x1ae28cc5b` in `AVFCapture` vs `0x1b12c2b0f` in `CMCapture`).
- Key `AVFCapture` offsets (max read offset in `0x1ae114e58` is `0x1e8`):
  - `+0x04` `AVGQCameraLiveEffectsCapability` (`N104=1, D421-D431=1`)
  - `+0x0d` `AVGQDeviceSupportsBravoCamera` (`N104=0, D421-D431=1`)
  - `+0x0e` `AVGQDeviceSupportsBravoPortrait` (`N104=0, D421-D431=1`)
  - `+0x2d` `AVGQDeviceSupportsPortraitIntensityAdjustments` (`1, 1`)
  - `+0x2e` `AVGQDeviceSupportsPortraitLightEffectFilters` (`1, 1`)
  - `+0x3f` `AVGQDeviceSupportsStageLightPortraitPreview` (`1, 1`)
  - `+0x43` `AVGQDeviceSupportsStudioLightPortraitPreview` (`1, 1`)
  - `+0x4a` `AVGQDeviceSupportsWideBravoCamera` (`1, 1` — **false on `D331p`!**)
  - `+0x77` `AVGQRearFacingCameraSuperWideCameraCapability` (`1, 1` — **false on `D331p`!**)
  - `+0x82` `AVGQRearFacingTelephotoCameraCapability` (`N104=0, D421-D431=1`)
  - `+0xd4` (f32) `AVGQWideCameraToTelephotoCameraRelativeZoomFactor` (`N104=NaN, D421-D431=2.0`)
  - `+0xd8` (i64) `AVGQAggregateDevicePhotoZoomFactor` (`N104=1000, D421-D431=2000`)
  - `+0xe0` (i64) `AVGQAggregateDeviceVideoZoomFactor` (`N104=600, D421-D431=1200`)
  - `+0x100` (i64) `AVGQCameraHDRVersion` (`3, 3`), `+0x108` `AVGQCameraMaxBurstLength` (`600, 600`)
- **Critical safety invariant:** Do **not** alias `D331p` to `D421-D431` (or spoof `IODeviceTree:/product/unique-model` to `D431AP`), because `D421-D431` advertises Ultra Wide (`RearSuperWide=1`, `WideBravoCamera=1`), different ISP tunings, and different `AVCaptureSession.plist` / `CameraSetup.plist` / `afpp` assets. In Phase 2, measure the exact authentic `D331p` (and `D321`/`D331`/`N841`) capability struct(s) directly from `22H390`'s cryptex (`094-33029-046.dmg.aea` — not currently decrypted on disk).

### 3.4 Secondary Observations Ruled / Deferred
- **`CameraUI.framework` (`0x1bf5fb000`):** Calls `MG` only for `HWModelUniqueStr`, `DeviceClassNumber`, `DeviceSupportsDynamicIsland`, `HasMesa`, `MonarchLowEndHardware`, `FrontCameraOffsetFromDisplayCenter`, `FrontCameraRotationForISP`, screen geometry, and `XriAxQ+...`/`UCG5MkV...` (does **not** query `DeviceSupportsDualCamera` directly). Contains a `35`-entry Swift model table (`0x1e6842000`: `iPhone12,1..iPhone19,4`) queried by `0x1bf699838` (default `35` for `iPhone11,6`, 9 callers — inspect post-RC-1 only if zoom/UI geometry differs).
- **`CMCapture` `D331p/AVCaptureSession.plist` vs `D431`:** `D331p` lacks `previewQualityAdjustedPhotoFilterRenderingSupported` (`0x1b0e0bc9c`) and `synchronizedStreamsBaseZoomFactorOverrides` (`0x1b0e0a280`) on `Back Dual Camera`, plus `SemanticRenderingVersion`, `livePhotoVitalityScoringSupported`, `objectDetectionSupported` on `CommonSettings`. Verify live post-RC-1 before editing any plist.
- **`AppleMCTF.bundle`:** `24B156` `VideoToolbox` searches `/System/Library/Video/Plug-Ins` directly (unlike virtual DSC `/System/Library/VideoCodecs/ave.videoencoder`); confirm live post-RC-1 that staged `22H390` `AppleMCTF.bundle` loads without `AVE_UC_Open` `0xe00002c2`.
- **`subcache .25.dylddata` slide info:** `map[1]` (`0x1e00e4000..0x1e1f58000`) uses `slideOff=0xd9e9554` (`sz=0xf52`), so any new pointer placed inside `.25.dylddata` **must** respect the DSC slide-info chain (and `CS_CodeDirectory` SHA-256 page slots).

---

## 4. Proposed Proper Long-Term Fix (Phase 2 Design)

### Owning Layer: Semantic `dyld_shared_cache` Resolver (Matching `DyldSharedCacheA12BasebandBootStrategyResolver.swift`)

Do **not** use `l8hybrid27.dylib` `DYLD_INTERPOSE` (misses `95` internal `AVFCapture` `bl` calls and skips 3rd-party apps under `RootHide` `whitelistMode=true`), and do **not** spoof `unique-model` / `FigCaptureGetModelSpecificName`.

1. **Measure authentic `22H390` `D331p` (and `D321`/`D331`/`N841`) structs** from `22H390`'s cryptex DSC (`094-33029-046.dmg.aea`) against the `24B156` `AVFCapture` (`177` `AVGQ*`) and `CMCapture` (`138` `CMGQ*`) schemas (verify every field offset and value, zero guessing from `D431`).
2. **Add `Sources/Liter8Core/Resolvers/Userland/DyldSharedCacheA12CameraCapsResolver.swift`** (exact `dsc-a12-camera-caps` plan, semantic discovery with uniqueness checks, zero hardcoded offsets, atomic `GuardedPatchApplier` + `CS_CodeDirectory` SHA-256 updates, negative tests):
   - Locate `AVFCapture` (`0x1ae114e58` loop + `41`-entry table in `.25.dylddata`) and `CMCapture` (`0x1b0dda538` loop + `41`-entry table in `.25.dylddata`) semantically via `AVGQDeviceSupportsBravoCamera` / `CMGQDeviceSupportsBravoCamera` CFString xrefs and `N104`/`D421-D431` corroborating table anchors.
   - Insert the authentic `D331p` (and sibling A12, if measured) entry cleanly into both tables — updating `.25.dylddata` `dyld_cache_slide_info` cleanly (or placing a verified non-slid PC-relative trampoline if `.11`/`.13` padding allows) — **without** altering any existing `N104`/`D421-D431`/etc. entry.
   - Covers `Camera.app`, `cameracaptured`, `FaceTime`, `Messages`, `SpringBoard`, and all 3rd-party apps (Instagram, TikTok, Discord, Snapchat) even under `whitelistMode=true`.
   - *(Note: `CMCapture` also supports `CMCapture.framework/D331p/BringupDefaultOverrides.plist` natively, but fixing both `AVFCapture` and `CMCapture` symmetrically in the DSC avoids split sources of truth.)*
3. **Cross-track dependency:** Coordinate with `@ane-espresso-arkit` (#25) for `AppleH11ANEInterface` ABI + `ImagingNetworks` `H11` weights (`64.7 MiB`) so Portrait/segmentation/SmartCam work end-to-end once `AVGQ*`/`CMGQ*` return authentic `D331p` values.
4. **Hygiene (fresh install):** Ensure `DisparityV3.bundle`, `UB.bundle`, `AppleMCTF.bundle`, and `AppleVideoEncoder.bundle` are deployed with `root:wheel` ownership by `scripts/hybrid_board_assets.py` / `scripts/hybrid_rootfs.py` (with updated `hybrid-overlay-manifest.json`), rather than `mobile:staff` tar copies.

### Exact Files to Edit in Phase 2
- `Sources/Liter8Core/Resolvers/Userland/DyldSharedCacheA12CameraCapsResolver.swift` (new)
- `Sources/Liter8CLI/Support.swift` & `Sources/Liter8CLI/PatchCommands.swift` (register `dsc-a12-camera-caps`)
- `scripts/hybrid_rootfs.py` (stage & verify `dsc-a12-camera-caps-records.json` alongside `dsc-a12-va-mask` and `dsc-a12-baseband-boot-strategy`, plus ensure `root:wheel` ownership on staged donor assets)
- `scripts/device_provision.py` / `device/sshrd_hybrid_transplant.sh` (sync patched `.11`, `.13`, `.25.dylddata` subcaches to Preboot Cryptex, mirroring `.19` sync in `256e5e8`)
- `Tests/Liter8CoreTests/` (unit + synthetic negative tests + exact-firmware verification for `dsc-a12-camera-caps`)
- `Tests/hybrid-rootfs-tests.py` & `Tests/test_hybrid_rootfs.py` (staging, rollback, idempotency, subcache verification)

### Smallest Discriminating Tests After Phase 2 Lands
1. Live probe (unlocked): `AVGestaltGetBoolAnswer(AVGQDeviceSupportsBravoCamera) == YES`, `AVGQCameraLiveEffectsCapability == YES`, `AVGQDeviceSupportsBravoPortrait == YES`, `AVGQWideCameraToTelephotoCameraRelativeZoomFactor == 2.0`, `AVGQDeviceSupportsWideBravoCamera == NO`, `AVGQRearFacingCameraSuperWideCameraCapability == NO`.
2. Open `Camera.app` unlocked with `idevicesyslog`: verify `1x`/`2x` buttons appear and switch `Back Dual Camera` `Wide <-> Tele`, zoom wheel/pinch works, live filters apply (check if `previewQualityAdjustedPhotoFilterRenderingSupported` is needed), Portrait mode appears (check `DisparityV3`/`UB` + ANE logs), and Flash/HDR/Live Photo/4K60/HEVC toggles match stock `iPhone11,6`.
3. Verify `AppleMCTF.bundle` loads without `AVE_UC_Open` `0xe00002c2` during video recording.
