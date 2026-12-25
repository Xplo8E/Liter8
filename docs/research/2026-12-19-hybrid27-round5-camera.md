# Hybrid iOS 27.2.1 (`24B156`) on `22H390` A12 (`iPhone11,6` / `d331pap`) — Round 5 Track 3: Camera & ISP

Date: 2026-12-19
Scope: Track 3 (`camera-isp`) root-cause investigation and semantic fix for pure black Camera preview (front and rear) on `iPhone11,6` / `d331pap` booted on the 964-record `boot-hybrid-sep` plan with all 40 `D331p` camera assets deployed.
Non-goals: Non-hybrid `boot-sep` (`274` kernel records, `devicetree-normal-sep`) is unchanged. No kernel shim or hardcoded runtime offset was added.

---

## 1. Executive Summary

| Finding | Primary Evidence | Fix Implemented | Status |
| --- | --- | --- | --- |
| **Root cause of black Camera preview (front & rear): missing `IODeviceTree:/product/unique-model`** | Live `camprobe` (`AVCaptureDeviceDiscoverySession`) returned **`Discovered 0 video devices`**. Live `cameracaptured` syslog failed at `FigCaptureModelSpecificSupport.m:315` (`"Failed to create plist url"`) and `FigCaptureSourceBackingsProvider.m:2319` (`err=-12780`, `"Created 0 in-memory built-in backings"`). Live `cam_mg_probe` returned **`MG[HWModelDescriptionForCamera] = (null)`** and **`FigCaptureGetModelSpecificName() = (null)`** even though `MG[HWModelStr] = D331pAP` and `/System/Library/PrivateFrameworks/CMCapture.framework/D331p/AVCaptureSession.plist` exists and parses cleanly (`dictCount=4`, `12,556` B). | Added `DeviceTreePatchPlan.normalHybridSEP` (`devicetree-normal-hybrid-sep`) to `DeviceTreePatcher.swift`, deriving `/product/unique-model` strictly from the root node's `compatible[0]` entry (`D331pAP\0` on `d331pap`), wired through `Support.swift`, `PatchCommands.swift`, and `scripts/boot_artifacts.py` (`LITER8_HYBRID_IOS27=1` + `LITER8_WITH_SEP=1`). Non-hybrid `devicetree-normal-sep` is untouched. | Implemented + unit/CLI/real-DeviceTree verified; **requires boot DeviceTree rebuild + reboot and hardware re-test.** |
| **Cross-track impact (`audio-haptics` and system-wide MG queries)** | In `24B156` `libMobileGestalt.dylib`, **all 6** `HWModelDescriptionFor*` keys (`ForCamera`, `ForAudio`, `ForAnalytics`, `ForAutomatedTesting`, `ForPowerPerf`, `ForUserVisibility`) delegate to `uCIk6n9Am5fsV2cTjhqFQw` (`HWModelDescriptionForAnalytics`), which reads **`IODeviceTree:/product/unique-model`**. | Covered automatically by the same `/product/unique-model` property in `devicetree-normal-hybrid-sep`. Alerted `@audio-haptics` on board (#13). | Verified statically in `24B156` `dyld_shared_cache_arm64e`; hardware re-test pending. |
| **Hardware & `AppleH10CameraInterface` ruled healthy** | Live `AppleH10CamIn` reports `FirmwareLoaded = Yes`, `ISPFirmwareVersion = "36.501"`, `ISPFirmwareLinkDate = "Apr 28 2026 - 23:43:43"`, `ISP_ResumeFirmware - result = 0x00000000`, all 4 sensors enumerate cleanly (`Back`, `BackTelephoto`, `Front`, `FrontInfrared`). Binary diff of `com.apple.driver.AppleH10CameraInterface` dispatch tables (`t0[0..6]`, `t1[0..86]`) and `AppleH10PearlCameraInterface` shows **identical `(si, bi, so, bo)`** between `22H390` and `24B156`. | None needed. | Verified statically and on live device. |
| **Deployed `D331p` camera assets verified present** | `work-d331pap-hybrid27/hybrid-bundle/hybrid-overlay-manifest.json` confirms `boardAssets: {board: "D331p", gpu: "g11p", missingCount: 298, totalMissingBytes: 24011950}` and `boot-kernel.json` (`964` records) includes `kernel.hybrid-iosurface: 85`. Live `/bin/ls` confirmed all 40 `D331p`/`g11p` camera assets exist on disk (`CMCapture.framework/D331p`, `Isp/afpp/d331p/ispane.afpp`, `ACTFramework`, `MediaToolbox`, `CMImaging/g11p`, `Portrait/g11p`, `AppleCVAPhoto/Resources/g11p`, and all 7 `VideoProcessors/*.bundle/g11p`). | None needed. | Verified on live device. |

---

## 2. Diagnostic Evidence Chain

### 2.1 Live Device Probes & Syslog

All device serial numbers, UIDs, nonces, and public keys seen in `ioreg` are intentionally omitted.

1. **Camera app launch syslog (`uiopen --bundleid com.apple.camera`, 265,740 lines captured):**
   - `applecamerad` opened `AppleH10CamIn` cleanly (`H10ISPDeviceOpen returned 0x00000000`).
   - `AppleH10CamIn::ISP_ResumeFirmware - result = 0x00000000, _numFailedISPResumes: 0`.
   - `Camera(CameraUI)` emitted repeated errors:
     `Attempted to change to mode Photo with an unsupported device (FrontAuto). Auto device for both positions unsupported, returning Auto device for same position anyway (FrontAuto).`
     (and the same for `FrontWide`).
   - `Camera(CoreMotion)` emitted `Bad device motion report,type,<private>,size,<private>` faults (separate `CoreMotion` delta, outside Camera discovery).
   - `applecamerad` logged `AudioUnitInitialize : kAudioServicesNoHardwareError` (`0x6e6f6877`) and `PrepareAudioCaptureSession returned 0xe00002c0` (audio subsystem, Track 2).
   - `ISPCPU` never received `CISP_CMD_CH_START` before shutting down on the 2s close timer.

2. **Headless `camprobe` (`AVCaptureDeviceDiscoverySession` + `AVCaptureSession`, signed ad-hoc with `com.apple.private.tcc.allow: [kTCCServiceCamera, kTCCServiceMicrophone]`):**
   - Output:
     ```
     AVAuthorizationStatus(video) = 3
     Discovered 0 video devices:
     NO back wide camera
     NO front wide camera
     ```
   - Matching `cameracaptured[70]` syslog (`camprobe_syslog.log`):
     - `tccd[50]` granted `camprobe` access to `kTCCServiceCamera`.
     - `H10ISPCaptureDeviceCreate` created `CMCaptureStream` for channels `0`, `1`, `2`, `3` (`Back`, `BackTelephoto`, `Front`, `FrontInfrared`).
     - `BWFigCaptureDevice` initialized and copied `SupportedPropertiesDictionary`.
     - `ISPCPU` completed `CISP_CMD_CH_DISTORTION_DATA_GET` cleanly (`4032x3024`).
     - Immediately afterward:
       ```
       cameracaptured(CMCapture)[70] <Error>: << ModelSpecific >> Fig assert: "plistURL" at bail (FigCaptureModelSpecificSupport.m:315) - Failed to create plist url (err=0)
       cameracaptured(CMCapture)[70] <Error>: <<<< FigCaptureSourceBackingsProvider >>>> Fig assert: "modelSpecificAVCaptureSessionPlist" at loopBail (FigCaptureSourceBackingsProvider.m:2319) - (err=0)
       cameracaptured(CMCapture)[70] <Error>: <<<< FigCaptureSourceBackingsProvider >>>> signalled err=-12780 at <>:2319
       cameracaptured(CMCapture)[70] <Error>: <<<< FigCaptureSourceBackingsProvider >>>> Fig assert: "err == 0 " at bail (FigCaptureSourceBackingsProvider.m:2356) - (err=-12780)
       cameracaptured(CMCapture)[70] <Error>: <<<< FigCaptureSourceBackingsProvider >>>> csu_createSourceInfoDictionariesFromAVCaptureSessionPlistForCaptureDeviceIDs: Error -12780 while creating FigCaptureDevice. Wiping com.apple.cameracapture.volatile
       cameracaptured(CMCapture)[70] <Notice>: <<<< FigCaptureSourceBackingsProvider >>>> cs_getBackingsForBuiltInCameras: Created 0 in-memory built-in backings
       cameracaptured(CMCapture)[70] <Notice>: <<<< FigCaptureSourceBackingsProvider >>>> cs_getBackingsForBuiltInCameras: 0 total in-memory backings
       camprobe(AVFCapture)[2744] <Notice>: <<<< AVCaptureDevice >>>> _registerVideoDevicesOnce: Did not find front wide camera.
       ```
   - Temporary probe binaries were removed from `.jbroot/var/tmp` after capture.

3. **Live `cam_mg_probe` (`MGCopyAnswer` + `FigCaptureGetModelSpecificName` + `NSBundle` resource check):**
   ```
   MG[HWModelDescriptionForCamera] = (null)
   MG[HWModelStr] = D331pAP (NSTaggedPointerString)
   MG[ProductType] = iPhone11,6 (__NSCFString)
   MG[HardwarePlatform] = t8020 (NSTaggedPointerString)
   dlopen CMCapture = 0x59310364d24ec0
   FigCaptureGetModelSpecificName() = (null)
   bundle = /System/Library/PrivateFrameworks/CMCapture.framework | resourcePath = /System/Library/PrivateFrameworks/CMCapture.framework
   sub=D331p exists=1 url1=/System/Library/PrivateFrameworks/CMCapture.framework/D331p/AVCaptureSession.plist url2=/System/Library/PrivateFrameworks/CMCapture.framework/D331p/AVCaptureSession.plist dictCount=4
   sub=D431 exists=1 url1=/System/Library/PrivateFrameworks/CMCapture.framework/D431/AVCaptureSession.plist url2=/System/Library/PrivateFrameworks/CMCapture.framework/D431/AVCaptureSession.plist dictCount=4
   sub=Default exists=0 url1=(null) url2=(null) dictCount=0
   sub=iOS exists=1 url1=/System/Library/PrivateFrameworks/CMCapture.framework/iOS/AVCaptureSession.plist url2=/System/Library/PrivateFrameworks/CMCapture.framework/iOS/AVCaptureSession.plist dictCount=22
   root url = (null)
   direct read bytes=12556 err=(nil)
   ```

4. **Live `sysctl` and `IODeviceTree:/product`:**
   - `hw.model: D331pAP`, `hw.machine: iPhone11,6`, `hw.targettype: D331p`, `hw.product: iPhone11,6`.
   - `IODeviceTree:/product` has **no** `unique-model` property.
   - `com.apple.MobileGestalt.plist` `CacheExtra` has `HWModelStr` (`/YYygAofPDbhrwToVsXdeA`) = `'D331pAP'`, and **none** of the 6 `HWModelDescriptionFor*` keys.

---

### 2.2 Disassembly Proof (`24B156` `dyld_shared_cache_arm64e.13`)

1. **`CMCapture`: `_FigCaptureGetModelSpecificName` (`0x1b0a75cb4` / `0x1b0a75cf0`, `37` callers in `CMCapture`):**
   - Calls `_MobileGestalt_copy_hwModelDescriptionForCamera_obj_stub` (`0x1b079b500` in `libMobileGestalt.dylib`), which executes `MGCopyAnswer(CFSTR("HWModelDescriptionForCamera"), NULL)`.
   - Strips trailing `"AP"` (`0x1e559d328`) or `"DEV"` (`0x1e559d348`) suffix (`"D331pAP"` -> `"D331p"`).
   - Maps `"v64s"` -> `"V64s"`; otherwise returns the stripped string.

2. **`CMCapture`: `_fcmss_createPropertyListForModelAndBundleIdentifier` (`0x1b0a75e14`, `FigCaptureModelSpecificSupport.m`):**
   - Uses `[NSBundle bundleWithIdentifier:@"com.apple.CMCapture"]` (`0x1e5598008`).
   - At `0x1b0a75e84`: `cbz x26, loc_1b0a75f3c` — when `modelName` (`x26`) is `nil`, it **skips** the `<modelName>/` and `Default/` subdirectory lookup completely.
   - Falls through to `loc_1b0a75f3c`: `[myBundle URLForResource:x22 withExtension:nil]` (bundle root, where `AVCaptureSession.plist` does not exist), hits `cbz x2, loc_1b0a76014`, logs `Fig assert: "plistURL" at bail (FigCaptureModelSpecificSupport.m:315) - Failed to create plist url`, and returns `nil`.
   - Caller `_csu_createSourceInfoDictionariesFromAVCaptureSessionPlistForCaptureDeviceIDs` (`0x1b0e0e1e0`, cold path `0x1b0ff8160` -> `0x1b0ff8194`) asserts `modelSpecificAVCaptureSessionPlist` at line `2319` (`0x90f`), signals `-12780` (`0xffffce14`), wipes `com.apple.cameracapture.volatile`, and produces `0` camera backings.

3. **`libMobileGestalt.dylib` (`dyld_shared_cache_arm64e.13` + `.25.dylddata` descriptor table):**
   All six `HWModelDescriptionFor*` keys delegate to `uCIk6n9Am5fsV2cTjhqFQw` (`HWModelDescriptionForAnalytics`), which reads **`IODeviceTree:/product/unique-model`** (`0x1e555eb60`):
   - `HWModelDescriptionForCamera` (`yAfB6E2v0++rHtdW7SDg8w`) — descriptor `.25+0x5454388`, getter `0x1b079b534` -> `uCIk6n9Am5fsV2cTjhqFQw`
   - `HWModelDescriptionForAudio` (`dW5fpt/6HhaTbnK/UqL6cA`) — descriptor `.25+0x5455e88`, getter `0x1b07cae94` -> `uCIk6n9Am5fsV2cTjhqFQw`
   - `HWModelDescriptionForAutomatedTesting` (`oQNDePXjSD1z7W0ddqt9tg`) — getter `0x1b07cc948` -> `uCIk6n9Am5fsV2cTjhqFQw`
   - `HWModelDescriptionForPowerPerf` (`b4e7mEbjqfewD6oXmo9U5g`) — getter `0x1b07c88a0` -> `uCIk6n9Am5fsV2cTjhqFQw`
   - `HWModelDescriptionForUserVisibility` (`ZGraRMW0TsxCvONeeJ5C2w`) — getter `0x1b07c8fd8` -> `uCIk6n9Am5fsV2cTjhqFQw`
   - `HWModelDescriptionForAnalytics` (`uCIk6n9Am5fsV2cTjhqFQw`) — descriptor `.25+0x5458588`, getter `0x1b079b56c` -> reads `"unique-model"` from `"IODeviceTree:/product"` (`0x1e555eb60`).

---

### 2.3 DeviceTree Comparison (`24B156` vs `22H390`)

| IPSW / DeviceTree | Root `compatible[0]` | `/product/unique-model` |
| --- | --- | --- |
| `24B156` `DeviceTree.d421ap.im4p` | `D421AP\0` | `D421AP\0` (present) |
| `24B156` `DeviceTree.d431ap.im4p` | `D431AP\0` | `D431AP\0` (present) |
| `22H390` `DeviceTree.d321ap.im4p` | `D321AP\0` | absent |
| `22H390` `DeviceTree.d331ap.im4p` | `D331AP\0` | absent |
| `22H390` `DeviceTree.d331pap.im4p` | `D331pAP\0` | absent |

Other `/product` properties present only in `24B156` `d431ap` (`alisha`, `bluetooth-lea2`, `bmu-board-id`, `bmu-chip-id`, `fdr-product-type`, `find-my`, `rear-cam-offset-from-center`, `sub-product-type`) reflect newer hardware features (UWB/tri-cam/BMU) and were not speculatively added. `arm-io/isp` differences (`swide`/`saca4`/`extclk4` vs `anselpmu_reset`/`boost_rail_en`/`hawk_pwr`/`pearl-hw-metrics`) likewise reflect physical triple-cam vs dual-cam hardware.

### 2.4 Kernel Driver Audit (`22H390` vs `24B156`)

- `com.apple.driver.AppleH10CameraInterface`: two `IOExternalMethodDispatch` tables (`stride=24`, `t0[0..6]` and `t1[0..86]`, `94` total entries) are **100% identical** in `(scalarInput, structInput, scalarOutput, structOutput)` between `22H390` and `24B156`. Added strings in `24B156` (`IOSurfaceHostOnly`, `remap allowed surface`, `OSValueObject<...>`) did not introduce any dispatch-size break.
- `com.apple.driver.AppleH10PearlCameraInterface`: 0 dispatch tables, identical string set (`+0 -0`).
- `com.apple.driver.AppleJPEGDriver`: `+96 -27` strings (validation bounds / clock helpers); no dispatch break affecting camera discovery.
- `com.apple.driver.VideoProcessing`: new in `24B156` (`VCPDRMService` / `VCPDRMUserClient` DRM helper, unrelated to preview discovery).
- `com.apple.driver.AppleM2ScalerCSCDriver` and `com.apple.driver.AppleAVE2`: major internal rewrites in `24B156`, not implicated in the discovery failure (re-check live after `/product/unique-model` is deployed if frame scaling/recording fails).

---

## 3. Changes Implemented

1. **`Sources/Liter8Core/Resolvers/DeviceTree/DeviceTreePatcher.swift`**
   - Added `DeviceTreePatchPlan.normalHybridSEP = "devicetree-normal-hybrid-sep"`.
   - Leaves `.restore`, `.normal`, and `.normalWithSEP` (`devicetree-normal-sep`) completely unchanged.
   - Derives `/product/unique-model` strictly from the root node's first NUL-terminated `compatible` entry via `deriveUniqueModel(from:)`, validating ASCII alphanumeric characters, length `3..<32`, and an `AP` or `DEV` suffix, failing closed on missing/unterminated/invalid `compatible` values (zero hardcoded board strings).
   - Preserves `APDemotion.isRequested` handling and lossless round-trip / post-write `verify(_:plan:)` semantics (including idempotency and mismatch detection).
2. **`Sources/Liter8CLI/Support.swift`**
   - Registered `"normal-hybrid-sep": DeviceTreePatchPlan.normalHybridSEP.rawValue` under `resolverGroups["devicetree"]`.
3. **`Sources/Liter8CLI/PatchCommands.swift`**
   - Listed `normal-hybrid-sep` in `componentDiscussion` help text for `devicetree`.
4. **`scripts/boot_artifacts.py`**
   - Added optional keyword argument `hybrid_ios27: bool = False` to `devicetree_plan(mode, *, with_sep=False, hybrid_ios27=False)`.
   - Returns `"normal-hybrid-sep"` when `mode == "normal"`, `with_sep=True`, and `hybrid_ios27=True`.
   - Fails closed if `hybrid_ios27=True` without `with_sep=True` or on `mode == "restore"`.
   - Default (`hybrid_ios27=False`) preserves `"normal-sep"` / `"normal"` / `"restore"`.
   - Passed `hybrid_ios27=hybrid_ios27` at the `build_normal_boot()` call site.
5. **`Tests/Liter8CoreTests/Resolvers/DeviceTree/DeviceTreeAndIM4PTests.swift`**
   - Added `testNormalHybridSEPDeviceTreeDerivesUniqueModelFromCompatible` (also verifying `.normalWithSEP` omits `/product/unique-model`, idempotency, and `DEV` suffix).
   - Added `testNormalHybridSEPDeviceTreeGuardsInvalidAndMismatchedUniqueModel` (missing/unterminated/non-AP-DEV/non-alnum/too-short `compatible`, `verify` failure on absent/mismatched `unique-model`, repair on re-patch).
6. **`Tests/boot_artifacts_sep_tests.py`**
   - Added `hybrid_ios27` positive and negative assertions to `test_devicetree_plan_selection` and updated `test_build_normal_boot_hybrid_ios27_selects_plan_and_records_manifest` to assert `("devicetree", "normal-hybrid-sep", ".DeviceTree.im4p")`.

---

## 4. Verification & Hardware Follow-Up

All checks run with direct exit-status inspection (no piped exit codes):

- `git diff --check` -> **`DIFF_EXIT=0`**.
- `python3 -m unittest -v Tests/boot_artifacts_sep_tests.py` -> **`PY_TEST_EXIT=0`**, **13/13 passed in 0.036s** (incl. `normal-hybrid-sep` selection and negative guards for `with_sep=False` and `mode="restore"`).
- `Tests/python-workflow-tests.py` -> skipped / failed to import (`ModuleNotFoundError: No module named 'usb'`; no `.venv` present in main repo or share worktree).
- `swift build --package-path <scratch-mirror> --product liter8` -> **`BUILD_EXIT=0`** (scratch mirror linking main `vendor/{libimg4-spm,idevicerestore}`, since `share` worktree vendor dirs are empty).
- `swift test --package-path <scratch-mirror> --filter DeviceTreeAndIM4PTests` -> **`TEST_EXIT=0`**, **11 executed, 5 passed, 6 skipped** (missing local `n104_24A5390f` private fixtures), **0 failures** in 0.005s.
- Built `liter8` CLI tested end-to-end (`resolve` / `apply` / byte-identical re-`apply` / `ipsw img4 im4p extract` + ADT parse) against real IPSW DeviceTrees -> **`rc=0`**:
  - `22H390 DeviceTree.d331pap.im4p`: `normal-sep` omits `unique-model`; `normal-hybrid-sep` adds `/product/unique-model = b'D331pAP\x00'`, omits `boot-ios-diagnostics`, preserves IM4P `dtre`, byte-idempotent.
  - `22H390 DeviceTree.d331ap.im4p`: `normal-sep` omits `unique-model`; `normal-hybrid-sep` adds `b'D331AP\x00'`, byte-idempotent.
  - `22H390 DeviceTree.d321ap.im4p`: `normal-sep` omits `unique-model`; `normal-hybrid-sep` adds `b'D321AP\x00'`, byte-idempotent.
  - `24B156 DeviceTree.d431ap.im4p`: `unique-model` reported `[already-applied]` (`b'D431AP\x00'`), byte-idempotent.
- Note: no kernel resolver was added or modified (`boot-hybrid-sep` kernel records unchanged; non-hybrid `boot-sep` stays `274` records and `devicetree-normal-sep`).

### Items Requiring Hardware Re-Test After Boot DeviceTree Rebuild & Reboot

1. Re-run `camprobe` and open Camera.app (front and rear) after booting with the rebuilt `devicetree-normal-hybrid-sep` DeviceTree (`IODeviceTree:/product/unique-model = "D331pAP\0"`).
   - Expected immediately: `MG[HWModelDescriptionForCamera] == "D331pAP"`, `FigCaptureGetModelSpecificName() == "D331p"`, `FigCaptureSourceBackingsProvider` loads `CMCapture.framework/D331p/AVCaptureSession.plist`, `camprobe` discovers built-in cameras and receives non-zero `420f` frames.
2. Watch `idevicesyslog` for secondary post-discovery mismatches once frames start flowing:
   - `CMCapture` `D331p/AVCaptureSession.plist` missing optional keys vs `D431` (e.g. `SemanticRenderingVersion`, `livePhotoVitalityScoringSupported`, `objectDetectionSupported`).
   - `BWPreviewStitcherNodeCoreImageArchive` (strings in `24B156` `CMCapture` reference `N104`, `D421`, `D431`).
   - `CMImaging` / `VideoProcessors/*.bundle/g11p/pipelines.g11p` Metal archive compatibility (recall `MercuryPosterExtension` logged `unable to find applegpu_g11p slice`).
   - `applecamerad` `PrepareAudioCaptureSession returned 0xe00002c0` (re-check after Track 2 + `unique-model` restores `HWModelDescriptionForAudio`).
   - `Camera(CoreMotion)` `Bad device motion report` faults (outside camera discovery).
3. Also note an unrelated observation from live syslog: `l8files.dylib` was loaded into `Camera` and `applecamerad` (`marker=0`, via its `Bundles` filter); verify whether it is intentionally inactive there.
