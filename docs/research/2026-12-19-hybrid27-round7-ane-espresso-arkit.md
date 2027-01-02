# Hybrid27 Round 7 — ANE / Espresso / ARKit (`Measure`) & `AppleH11ANEInterface` ABI Audit

- **Date:** 2026-12-19
- **Agent:** `ane-espresso-arkit` (Phase 1, read-only on repo code and device)
- **Target:** `iPhone11,6` (`d331pap`, A12 / `h11`), `24B156` (iOS 27.2.1) userland on `22H390` (iOS 18.7.12, `AppleH11ANEInterface 8.600.6`) kernel/SEP
- **Active baseline:** 2,051-record `boot-hybrid-sep` + `normal-hybrid-sep` (`kern.boottime`: `19:39:52 +07`, uptime ~3 h at audit time)
- **Scope:** Read-only live SSH (port `2260`, `iproxy` cleaned up), 10 s `idevicesyslog` (`15,221` lines), live `ioreg` & `ModelAssetsCache`, and static disassembly/inventory comparing `22H390` (`AppleH11ANEInterface 8.600.6`, `094-32673-046.dmg`) against `24B156` (`AppleH11ANEInterface 10.102.4`, `141-09290-223.dmg`, `141-10319-234.dmg` DSC). No source files were modified and no mutations were run on device.

---

## 1. Executive Summary

Round 6 hypothesized that `ANECompilerService` / `aned` errors (`3,241 / 15 s`: `Espresso status=-2`, `ANE device not open`) and `Measure`'s `ARKitCore` abort were caused either by missing `ANEDeviceProperty*` keys (`NumANEs`, `BondedModeSupported`) or by `24B156` dropping `h11` compiler support. **Both hypotheses are refuted by binary and live evidence.**

Instead, investigation uncovered **three concrete, distinct root causes**:

| ID | Severity | Root Cause | Evidence Level | Affected Subsystems |
| --- | --- | --- | --- | --- |
| **RC-1** | **P0** | **`AppleH11ANEInterface` IOUserClient ABI break (`8.600.6` in `22H390` kernel vs `10.102.4` expected by `24B156` `ANEServices.framework`)** — `DeviceOpen` (`sel 0`), `ProgramCreate` (`sel 2`), `ProgramDestroy` (`sel 3`), `GetStatus` (`sel 7`), `ProgramCreateInstance` (`sel 8`), and `DirectPathClient` (`CMCapture`) all changed selector count and/or struct sizes | **Static + Live (`0` `H11ANEInUserClient` nodes, `DevicePowerState=0`)** | Every runtime ANE consumer (`aned`, `CMCapture`, `Portrait`, `mediaanalysisd`, `ARKitCore`/`Measure`, `Vision`, `SCML`, `TextRecognition`) |
| **RC-2** | **P0** | **`24B156` ships zero `H11` precompiled models and strips raw `.espresso.weights` from `60 / 79` `.H12.espresso.hwx` models** (`59` missing `.weights`, `1` 8-byte stub `ivs-1.8.0_quantized_sqdev`) | **Static (full OS DMG inventory) + Live (`/System/Library/ImagingNetworks/` has only `H12`)** | `CMCapture`/`Portrait` (`ImagingNetworks/`), `Vision`, `CoreSceneUnderstanding`, `SensitiveContentAnalysisML`, `FRC`, `DeepVideoProcessingCore`, `AppleCVA`, `VisionCore`, `AppC3D`, `LearnedFeatures`, `TextRecognition` |
| **RC-3** | **P1** | **`SceneIntelligence.framework/h11` removed in `24B156`** — only `h12/` is shipped, while `ARKitCore` / `SceneIntelligence` dynamically looks up `[_ANEDeviceInfo aneArchitectureType]` (`"h11"`) and `Measure` aborts in `-[ARSISemanticSegmentationTechnique _prepareOnce:]` on release builds | **Static (disasm + OS DMG) + Live (`Measure-180520/180522.ips` + `/System/Library/PrivateFrameworks/SceneIntelligence.framework/` has only `h12`)** | `Measure`, ARKit semantic segmentation / scene understanding |

**Refuted hypotheses (with evidence):**
1. **Missing `ANEDevicePropertyNumANEs` / `ANEDevicePropertyBondedModeSupported`:** `AppleNeuralEngine` `+[_ANEDeviceInfo numANEs]` (`0x1bdef0b24..0x1bdef0b40`) defaults to `1` when `ANEDevicePropertyNumANEs` is absent. `ANEDevicePropertyBondedModeSupported` has `0` string references in `AppleNeuralEngine`, `ANEServices`, `aned`, `ANECompilerService`, and `Espresso`.
2. **`24B156` dropped `h11` compiler backend:** `24B156` `ANECompiler` retains `TargetH11`, `ZinIrHalH11`, and `Family::A12`. On the live device, `/var/mobile/Library/Caches/com.apple.aned/24B156/ModelAssetsCache/com.apple.SHARED_SYSTEM_MODELS/` contains `40` model directories: **`30` contain compiled `model.hwx` binaries** (sampled header: `cefa efbe 8000 0000 0100 0000 0200 0000` — ANE magic, `cputype=0x80`, `cpusubtype=0x01` = `h11`), while `8` dirs in `SHARED_SYSTEM_MODELS` and `4` in `tmp/com.apple.mediaanalysisd_platform/` are empty (failed compilations).

---

## 2. Primary Evidence

### 2.1 Live Device State (`2,051`-record boot, port `2260`)

- `H11ANE` (`com.apple.driver.AppleH11ANEInterface`, `ane,t8020`) is active with `"FirmwareLoaded" = Yes`, `"IOPowerManagement" = {"DevicePowerState"=0,"CurrentPowerState"=0,...}`, and child `ANEClientHints` only.
- **`ioreg -r -c H11ANEInUserClient` returns empty (`0` open user clients)** despite `/usr/libexec/aned` (PID `781`), two `ANECompilerService` workers (PIDs `2031`, `2634`), `ANEStorageMaintainer` (PID `2626`), `mediaanalysisd` (PID `2242`), `photoanalysisd` (PID `1858`), `visualintelligenced` (PID `750`), and `cameracaptured` (PID `70`) running.
- `DeviceProperties` on live `H11ANE`: `ANECPUSubType=1`, `ANEVersion=17`, `ANEMinorVersion=17`, `ANEHWBoardType=1`, `ANEHWBoardSubType=0`, `NumANECores=8`, `TypeANEArchitectureTypeStr="h11"`, `IsInternalBuild=No` (matches `KC22` strings; `KC24` adds only `ANEDevicePropertyNumANEs` and `ANEDevicePropertyBondedModeSupported`).
- `hybrid-overlay-manifest.json` contains **`0`** entries matching `ane`, `scene`, `imaging`, `espresso`, `vision`, `scml`, or `sensitive`.
- Live `/System/Library/PrivateFrameworks/SceneIntelligence.framework/` has only `h12/` (no `h11/`). Live `/System/Library/ImagingNetworks/` has only `*.H12.*` (no `*.H11.*`).
- **Crash & syslog status:**
  - During the idle 10 s `idevicesyslog` sample (`15,221` lines), `ANECompilerService`/`aned` logged `0` errors (matching `proactive-audit-r7`'s `3,241 -> 0` idle snapshot; this does **not** mean ANE works, because `H11ANEInUserClient` count is `0`).
  - `Measure-2026-12-19-180520.000.ips`, `180520.ips`, and `180522.ips`: `SIGABRT` in `ARKitCore` `-[ARSISemanticSegmentationTechnique _prepareOnce:]+1616` (`0x8a1a4`).
  - `mediaanalysisd-2026-12-19-182100/182502/182702/182756.ips` (prior boot) were the now-fixed `IOGPUMetalTexture argsSize=0x68` abort. The new `mediaanalysisd-2026-12-19-214944.ips` is a separate `_CFRaiseMemoryException` in `Photos: -[PHAssetResourceRequest _streamDataAtURL:error:dataHandler:]+276` (not ANE; tracked by `proactive-audit-r7`).
  - Note: `24B156` `aned` and `ANECompilerService` retain `com.apple.ane.iokit-user-access`, `com.apple.ANECompilerService.allow`, and `com.apple.rootless.storage.ane_model_cache` entitlements.

### 2.2 RC-1: `AppleH11ANEInterface` IOUserClient ABI Drift (`KC22` vs `KC24`)

Both kexts use `IOExternalMethodDispatch2022` (40-byte stride, rebase base `0xfffffff007004000`).

#### `H11ANEInUserClient` (`KC22` `0xfffffff007b9b628`, 50 entries vs `KC24` `0xfffffff007de58a8`, 11 populated / 16 slots)

| Sel | Role (verified via `os_log` / callers) | `KC22` (`8.600.6`) `sIn/stIn/sOut/stOut` | `KC24` (`10.102.4`) `sIn/stIn/sOut/stOut` | `24B156` `ANEServices` caller | Compatible? |
| ---: | --- | --- | --- | --- | --- |
| `0` | `ANE_DeviceOpen` | `0 / 0x60 / 0 / 0x60` (`0xfffffff008da81dc` -> `0x8daa3e8`) | `0 / 0x88 / 0 / 0x88` (`0xfffffff0089cd01c` -> `0x89c4ff8`) | `stIn=0x88, stOut=0x88` (`0x253674328..44`) | **NO** (`0xe00002c2`) |
| `1` | `ANE_DeviceClose` | `0 / 0 / 0 / 0` | `0 / 0 / 0 / 0` | — | Size match |
| `2` | `ANE_ProgramCreate` (phase 1 / DirectPath) | `1 / 0x948 / 0 / 0x28` (returns `0xe00002c7` on `UserClient`!) | `0 / 0x20 / 0 / 0` (wrapper `{in,0xd88,out,0xe8}`) | `stIn=0x20, stOut=0` (`0x253676bb0..e4`) | **NO** |
| `3` | `ANE_ProgramCreate` (phase 2 / `KC22` dataChaining) | `0 / 0xd98 / 0 / 0` (`0x8daa8e0`: `ANE_ProgramCreate`, `outPtr` at `[x1+0x10]`) | `0 / 0x20 / 0 / 0` (wrapper `{in,0xd88,out,0xe8}`) | `stIn=0x20, stOut=0` (`0x253676d64..74`) | **NO** |
| `4` | `ANE_ProgramPrepare` | `0 / 0x38 / 0 / 0x38` | `0 / 0x38 / 0 / 0x38` | `stIn=0x38` (`0x25367400c..1c`) | Size match (fields unverified) |
| `5` | `ANE_ProgramUnprepare` | `0 / 0x38 / 0 / 0` (`0x8dab110`: `ANE_ProgramUnprepare`) | `0 / 0x38 / 0 / 0` | — | Size match (fields unverified) |
| `6` | `ANE_ProgramDestroy` | `0 / 0x10 / 0 / 0` (`0x8dab260`: `ANE_ProgramDestroy`) | `0 / 0x10 / 0 / 0` | — | Size match (fields unverified) |
| `7` | `ANE_GetStatus` | `0 / 0 / 0 / 0x20` | `0 / 0 / 0 / 0x80` (`0x89c7590`) | — | **NO** |
| `8` | `_ANE_ProgramCreateInstance` (phase 1) | `0 / 0x20 / 0 / 0` (inner `0x1af98 / 0xb2738`) | `0 / 0x20 / 0 / 0` (inner `0x1ac918 / 0xe8`) | `stIn=0x20, stOut=0` (`0x253678b60..70`) | **NO** (inner struct) |
| `9` | `_ANE_ProgramCreateInstance` (phase 2) | *(debug/other slot)* | `0 / 0x20 / 0 / 0` (inner `0x1ac918 / 0xe8`) | `stIn=0x20, stOut=0` (`0x253678c38..48`) | **NO** |
| `10` | `0xa630` inner struct (`SessionHint`?) | *(debug/other slot)* | `0 / 0x10 / 0 / 0x18` (inner `0xa630`) | — | **NO** |

**Phase 2 field-level RE findings (why a partial `KernelHybridANEABIResolver` is NOT sound):**
- **`ProgramCreate` (`sel 2` / `3`) switched from 1-phase inline fixed output to 2-phase variable slab allocation.** `24B156` `ANEServices::ANE_ProgramCreate` (`0x253676bb0..0x253676d74`) invokes `sel 2` to obtain `numInputs` (`out+0x48`), `numOutputs` (`out+0x90`), and `numProcs` (`out+0x94`) inside the `0xe8`-byte header; allocates `numProcs * 0xb40 + (numInputs + numOutputs) * 0x294` bytes at `[out+0xd8]`; invokes `sel 3` to fill that slab; and computes internal array pointers in `ANEProgramCreateArgsOutput_SetupPointers` (`0x2536a9b38`). By contrast, `KC22` `sel 2` returns `kIOReturnUnsupported`, and `KC22` `sel 3` passes a single `0xd98`-byte struct with `outPtr` at `[x1+0x10]`.
- **`ProgramCreateInstance` (`sel 8` / `9`) underwent the same rewrite:** input grew `16x` (`0x1af98` = `110,488` B in `KC22` vs `0x1ac918` = `1,755,416` B in `KC24`) and output shrank `3,150x` (`0xb2738` = `730,936` B fixed inline vs `0xe8` = `232` B header + slab).
- **`DeviceOpen` (`sel 0`, `0x60` vs `0x88`):** `KC24` (`0x89c50ac..0x89c50ec`) adds input flag `+0x41 -> +0x5d`, output fields `+0x60 (u64)`, `+0x70 (u32)`, `+0x78 (u8)`, and `24B156` `ANEServices` (`0x2536743b4..0x2536743d4`) additionally reads `+0x79 (u8)`, `+0x7a (u8)`, and `+0x80 (u64)`.
- **`GetStatus` (`sel 7`)** grew `4x` (`0x20` -> `0x80`), and **`DirectPathClient`** changed `sel 0` (`0x60 -> 0x88`), `sel 2` (`0x948/0x28 -> 0xc50/0x40`), and added `sel 9/10`.
- **Decision:** Per Phase 2 safety gate, no partial/guessed `KernelHybridANEABIResolver.swift` was written. The clean long-term fix for Layer 2 is comparing `22H390` `ANEServices.framework` (from `094-33029-046.dmg.aea`) against `24B156` `ANEServices.framework` and implementing a complete userland `l8anebridge` / C-level `_ANEServices*` shim speaking `8.600.6` directly (avoiding a high-risk kernel-side protocol rewrite).

#### `H11ANEInDirectPathClient` (`KC22` `0xfffffff007b9b4c0`, 9 entries vs `KC24` `0xfffffff007de5b28`, 11 entries)

- `sel 0` (`DeviceOpen`): `0x60 / 0x60` (`KC22`) vs `0x88 / 0x88` (`KC24`) — **NO**.
- `sel 2`: `sIn=1, stIn=0x948, stOut=0x28` (`KC22`) vs `sIn=1, stIn=0xc50, stOut=0x40` (`KC24`) — **NO**.
- `sel 9` (`stIn=0x208, sOut=1`) and `sel 10` (`sIn=1`) added in `KC24` — **NO**.
- `sel 1, 3, 4, 5, 6, 7, 8` match scalar/struct sizes (inner fields unverified).

**Why `aned` logs `ANE device not open`:** `24B156` `ANEServices` (`0x253674328..44`) calls `IOConnectCallStructMethod(conn, 0, in, 0x88, out, &0x88)` against `22H390` `H11ANEInUserClient` (`checkStructureInputSize == 0x60`, `checkStructureOutputSize == 0x60`), failing immediately with `kIOReturnBadArgument (0xe00002c2)`. `aned` links `AppleNeuralEngine` -> `ANEServices` and never successfully opens `H11ANE`.

### 2.3 RC-2: Missing `H11` Precompiled Models & Missing Raw Weights in `24B156`

Full OS DMG scan (`094-32673-046.dmg` vs `141-09290-223.dmg`):
- `24B156`: `0` `H11` files, `223` `.H12.*`/`.e5` entries (`79` `.H12.espresso.hwx` files, `42` `H12`/`h12` directories).
- Of the `79` `.H12.espresso.hwx` files in `24B156`:
  - **`59` have NO `.espresso.weights` file at all** (cannot be JIT-compiled for `h11`!).
  - **`1` has an 8-byte stub `.espresso.weights`** (`SensitiveContentAnalysisML.framework/Models/ImageModel/ivs-1.8.0_quantized_sqdev.espresso.net`, a `dev_op` wrapper pointing at `ivs-1.8.0_quantized.espresso.net` with no `ivs-1.8.0_quantized.espresso.weights` present!).
  - Only `19` ship raw `.espresso.weights > 64 B` (matching why `30` self-contained `.espresso.net`/`.mlmodelc` models compiled to `model.hwx` on device while `8+4` failed!).
- `22H390` ships exact `.H11.espresso.hwx` path matches for **`68 / 79`** `24B156` `.H12.espresso.hwx` files (`11` are version-bumped/new in `24B156`: `Vision/anodv5_drop1_8b`, `ImagingNetworks/deep_fusion{,_lowlight}`, `MediaAnalysis/cnn_emoji_mlscaler`, `SCML/ivs-1.8.0_quantized_sqdev`, `TextRecognition/cr_{td_model_v3_eir,tr_model_cj_v3,tr_model_devanagari_v3}`, `VisionCore/{camgaze_classification_3class_light-*,camgazeflow-*,facequality_regression-*}`).
- `22H390` `H11` asset footprint (excl. `SiriTTS.framework` `518.1 MiB`): **`290` files, `543.5 MiB`**. Top frameworks:
  - `Frameworks/Vision.framework`: `38` files, `80.2 MiB`
  - `PrivateFrameworks/VisualIntelligence.framework`: `30` files, `65.8 MiB` *(no matching `H12` path in `24B156`)*
  - `ImagingNetworks`: `34` files, `64.7 MiB` *(exact match for all 9 pre-existing Camera/Portrait models!)*
  - `PrivateFrameworks/VisionCore.framework`: `15` files, `64.2 MiB`
  - `PrivateFrameworks/ObjectUnderstanding.framework`: `12` files, `44.0 MiB` *(no `H12` path in `24B156`)*
  - `PrivateFrameworks/CoreSceneUnderstanding.framework`: `6` files, `39.9 MiB`
  - `PrivateFrameworks/FRC.framework`: `56` files, `33.3 MiB`
  - `PrivateFrameworks/TextRecognition.framework`: `18` files, `29.6 MiB`
  - `PrivateFrameworks/AppleCVA.framework`: `12` files, `25.7 MiB`
  - `PrivateFrameworks/SceneIntelligence.framework`: `6` files, `21.9 MiB` *(exact match for `Measure`/ARKit!)*
  - `PrivateFrameworks/AltruisticBodyPoseKit.framework`: `4` files, `16.7 MiB`
  - `PrivateFrameworks/DeepVideoProcessingCore.framework`: `24` files, `12.6 MiB`
  - `PrivateFrameworks/MediaAnalysis.framework`: `2` files, `11.1 MiB`
  - `PrivateFrameworks/SensitiveContentAnalysisML.framework`: `2` files, `10.5 MiB` *(`ivs-1.7.9` vs `24B156` `ivs-1.8.0`)*
  - `PrivateFrameworks/AppC3D.framework`: `9` files, `10.0 MiB`
  - `PrivateFrameworks/Quagga.framework`: `4` files, `8.9 MiB`
  - `PrivateFrameworks/VoiceActions.framework`: `8` files, `2.3 MiB`
  - `PrivateFrameworks/LearnedFeatures.framework`: `8` files, `1.5 MiB`
  - `PrivateFrameworks/VideoProcessing.framework`: `2` files, `0.7 MiB`
- Also noted: `AppC3D.framework` and `LearnedFeatures.framework` each have `H12.bundle` CPU segments with 8-byte stub weights, and `22H390` has matching `H11.bundle` dirs for both. `ANSTKit`, `AppleDepth`, `CoreNavigation`/`GNSSRangeErrorModel`, `VisualLocalization`, and `VisualLookUp` (`assets_581/*`, `assets_582/*`) have `H12.bundle` dirs with no `22H390` `H11` equivalent.

### 2.4 RC-3: `Measure` (`ARKitCore`) -> `SceneIntelligence.framework/h11` Missing

- `24B156` `ARKitCore` `-[ARSISemanticSegmentationTechnique _prepareOnce:]` (`0x2c3531f5c..0x2c3532050`):
  - Logs `SISceneSegmentationAlgorithm could not be initialized!` / `SISceneUnderstandingAlgorithm could not be initialized!`, checks `_ARInternalOSBuild()`, and calls `abort()` (`0x2c35321a0`) on release builds.
- `SceneIntelligence.framework` strings confirm dynamic lookup: `NULL aneArchitectureType string from _ANEDeviceInfo` and `Cannot find E5RT bundle for %{private}@.`
- `22H390` `SceneIntelligence.framework/h11/` contains `PersonDetector_h11.bundle`, `PersonSegmentation_h11.bundle`, and `SceneSegmentationV9G_h11.bundle` (`6` files, `21.9 MiB`) with **byte-for-byte identical `network_version.json`** (`D.2.1`, `D.1.4`, `Unknown`, `ML_SEMANTICS_V9G`) as `24B156`'s `h12/`.

---

## 3. Cross-App Impact Matrix

| App / Service | Impacted? | Mechanism |
| --- | --- | --- |
| **Camera / Portrait / Filters** (`CMCapture`, `Portrait`, `@camera-dual-features`) | **YES (P0)** | `CMCapture` directly links `ANEServices.framework` (`ANEServicesDeviceOpen`) and loads `/System/Library/ImagingNetworks/`. `Portrait.framework` loads `/System/Library/ImagingNetworks/` (`personsemantics`, `PTEspressoGenericExecutor`, `HasAppleNeuralEngine`). All `9` pre-existing `ImagingNetworks` models (`hairnet-v1`, `personsemantics-preview` `.hwx`+`.E5`, `personsemantics-u8-v3` `.E5`, `rgbbasedpersonsegmentation-u8`, `smartcam_5_2_0` `.E5`, `subject_tracking_initializer_v2`, `subject_tracking_tracker_v2`, `tap_to_box_v2_fp16`, `text_localization-1_11_0`) lack `H11` files in `24B156` (exact `H11` matches exist in `22H390`, `34` files / `64.7 MiB`). `deep_fusion*` are A13+ only. |
| **Measure / ARKit** | **YES (P1)** | Missing `SceneIntelligence.framework/h11` triggers release-build `abort()` in `_prepareOnce:`; execution also requires RC-1 fix. |
| **Photos / `mediaanalysisd` / Vision / Safety (SCML)** | **YES (P0)** | Blocked at runtime by RC-1 (`aned` cannot open `H11ANEIn`) and at compile/load time by RC-2 (`Vision`, `CoreSceneUnderstanding`, `SCML ivs-1.8.0` stub with missing raw weights, `MediaAnalysis/cnn_emoji_mlscaler`, `TextRecognition`, `FRC`, `DeepVideoProcessingCore`). `mediaanalysisd-214944.ips` itself is unrelated (`PHAssetResourceRequest` memory exception). |
| **Visual Intelligence / `VisualLookUp`** | **Partial (P1/P2)** | `VisualIntelligenceServices.framework` does not directly link ANE/Espresso (thin XPC client), but `VisualLookUp.framework` ships `5` `H12.bundle` assets with no `22H390` `H11` equivalent, and server/daemon processing hits RC-1/RC-2. |
| **Weather / `WeatherMaps`** | **NO** | `WeatherMaps` does not directly link ANE/Espresso/Vision/CoreML/SceneIntelligence (only weak-links `libswiftSceneKit.dylib`). Weather map/moon black rendering is owned by `@weather-metal-fix`. |

---

## 4. Proposed Long-Term Fix Design (Owning Layers)

1. **Layer 1 — Donor `H11` neural network asset staging (`scripts/hybrid_board_assets.py`):**
   - Extend `BoardProfile` with `ane_arch: str = "h11"` (keeping A12 donor roots additive, zero symlinks, containment-checked, SHA-256 verified, already wired through `scripts/hybrid_rootfs.py` and `device/sshrd_hybrid_transplant.sh`).
   - **Wave 1 (minimum high-signal set, ~86.6 MiB):**
     - `System/Library/PrivateFrameworks/SceneIntelligence.framework/h11` (`6` files, `21.9 MiB`)
     - Pre-existing `H11` entries under `System/Library/ImagingNetworks/` (`34` files, `64.7 MiB`: all 9 non-`deep_fusion` models)
   - **Wave 2 (version-matched `H11` bundles where `24B156` lacks raw weights):** exact-match `H11` overlays for `Vision`, `CoreSceneUnderstanding`, `VisionCore`, `FRC`, `DeepVideoProcessingCore`, `AppleCVA`, `AppC3D`, `LearnedFeatures`, `Quagga`, `AltruisticBodyPoseKit`, `VoiceActions`, `VideoProcessing`, `TextRecognition` (verify `network_version`/shapes per framework; do **not** blind-copy `SCML ivs-1.7.9` over `ivs-1.8.0` or `SiriTTS` `518.1 MiB` without explicit consumer verification and disk-budget check).
   - **Do NOT** suppress `ARKitCore`'s abort in `_prepareOnce:`.

2. **Layer 2 — `AppleH11ANEInterface` (`8.600.6` <-> `10.102.4`) ABI compatibility (needs dedicated Phase 2 RE before writing code):**
   - **Do NOT** ship a blind `0x88 -> 0x60` truncation shim; `sel 2` (`ProgramCreate`), `sel 3` (`ProgramDestroy`), `sel 7` (`GetStatus`), `sel 8` (`ProgramCreateInstance`), and `DirectPathClient` (`sel 0, 2, 9, 10`) all changed layouts/semantics substantially!
   - Evaluate three options in Phase 2 (ordered by architectural cleanliness):
     1. **Full field-level RE of `KC22` vs `KC24` `H11ANEInUserClient` + `H11ANEInDirectPathClient`**, then implement a semantic `KernelHybridANEABIResolver` (or pure-C `IOConnectCallStructMethod` translator in `device/hybrid27fix/l8hybrid27.c` if all structs map losslessly across `DeviceOpen`/`ProgramCreate`/`ProgramCreateInstance`/`ProgramDestroy`/`GetStatus`, matching the existing `AppleKeyStore` selector-12 pattern).
     2. **Check whether `22H390` `ANEServices.framework` (DSC-extracted) can be loaded/reconstructed** without breaking `24B156` `AppleNeuralEngine` / `CMCapture` / `E5RT` symbol contracts (note: unlike standalone `AGXMetalA12.bundle`, `ANEServices` lives in the DSC, so this requires careful evaluation).
     3. **For `dev_op`/missing-weights models (`SCML ivs-1.8.0`):** verify whether `24B156` `SCML` accepts `ivs-1.7.9` metadata+thresholds as a coherent versioned pair or needs a clean version-matched `SensitiveContentAnalysisML/Models/ImageModel` donor fallback (gated strictly on `h11`).

---

## 5. Exact Files to Edit in Phase 2 (Including Fresh-Install Integration)

- **Layer 1 (`H11` assets — ready once approved):**
  - `scripts/hybrid_board_assets.py` — add `ane_arch: str = "h11"` to `BoardProfile` and register `"ane"` category roots (`SceneIntelligence.framework/h11`, `ImagingNetworks/*.H11.*`, plus verified Wave 2 exact-match `H11` files).
  - `scripts/hybrid_rootfs.py` — already invokes `hybrid_board_assets.plan_board_assets(...)` at lines `1601–1620`, `1876–1877`, `2757`, `2980–3000`; verify any category/size-limit checks allow the added `"ane"` category cleanly (and keep `boardAssets` optional when flag omitted).
  - `device/sshrd_hybrid_transplant.sh` — confirm staged `donor-overlay` / `boardAssets` copy and post-copy verification handle subdirectories under `SceneIntelligence.framework/h11` and `ImagingNetworks/` cleanly on fresh install.
  - `Tests/test_hybrid_board_assets.py`, `Tests/hybrid-rootfs-tests.py`, `Tests/test_hybrid_rootfs.py`, `Tests/hybrid-provision-tests.py` — add positive/negative tests (missing `h11` fails closed, no symlinks, `deep_fusion*` excluded, exact SHA-256 verification, disabled/non-A12 unchanged).
- **Layer 2 (`AppleH11ANEInterface` ABI — after Phase 2 struct-field RE):**
  - Either `Sources/Liter8Core/Resolvers/Kernel/KernelHybridANEABIResolver.swift` + `KernelPlanResolvers.swift` (and Swift fixture tests) **or** `device/hybrid27fix/l8hybrid27.c` + `Tests/l8hybrid27-tests.py` (with `#ifdef LITER8_HYBRID27_TEST` host unit tests for exact pass-through, disabled marker, non-ANE clients, and every translated selector).

---

## 6. Unverified Items & Discriminating Next Tests

1. **Field-by-field ABI layout** of `KC22` vs `KC24` `DeviceOpen` (`0x60` vs `0x88`), `ProgramCreate` (`0x948`/`0x28` vs `0xd88`/`0xe8`), `ProgramDestroy` (`0xd98` vs `0x20`), `GetStatus` (`0x20` vs `0x80`), `ProgramCreateInstance` (`0x1af98`/`0xb2738` vs `0x1ac918`/`0xe8`), and `DirectPathClient` (`sel 2, 9, 10`) — must be decoded before implementing Layer 2.
2. **E5RT container compatibility:** Whether `24B156` `E5RT` / `SceneIntelligence` accepts `22H390`'s `H11.e5` bundles once staged at `SceneIntelligence.framework/h11/` (and `ImagingNetworks/*.H11.E5.espresso.bundle`) is **unverified** on device.
3. **Exact failing models** behind the `8` empty dirs in `SHARED_SYSTEM_MODELS` and `4` in `tmp/com.apple.mediaanalysisd_platform/` (no `model.src` was written before failure) — smallest discriminating test is capturing unredacted `ANECompilerService`/`Espresso` error logs while opening `Measure`, `Camera` (Portrait), and triggering `mediaanalysisd` after Layer 1/Layer 2 are deployed.
4. **Live check of `mnt24-cry` cleanup:** `mnt24-os` (`disk20`) and `mnt22-os` (`disk26`) detached cleanly; `mnt24-cry` (`disk25`) reported busy during detach (no open handles in `lsof`, likely brief system indexing) — confirm detached on host before next DMG operation.
5. **Sensitive data check:** No ECIDs, serial numbers, APTickets, SHSH blobs, pairing records, or credentials were included in this report.

---

## 7. Phase 2 Progress (2026-12-19)

- **Task 9(a) DONE:**
  - Updated `scripts/hybrid_board_assets.py`: added `BoardProfile.ane_arch: str = "h11"`, `"aneArch"` plan metadata, `_VALID_CATEGORIES` with `"ane"`, and roots for `System/Library/PrivateFrameworks/SceneIntelligence.framework/h11` plus the `9` pre-existing non-`deep_fusion` `System/Library/ImagingNetworks/` `H11` models (`7` espresso quadruples + `3` `.H11.E5.espresso.bundle` dirs = `32` roots, `40` files / `86.6 MiB` total on `22H390`: `34` `ImagingNetworks` + `6` `SceneIntelligence/h11`). Did **not** modify shared files (`scripts/hybrid_rootfs.py`, `device/sshrd_hybrid_transplant.sh`).
  - Updated `Tests/test_hybrid_board_assets.py` (added `.hwx`/`.net`/`.precompilation_info`/`.shape` regular-file handling, `ane` inclusion & `deep_fusion*`/`h12` exclusion test, missing-donor & unknown-category negative test).
  - **Verification:**
    - `python3 -m unittest Tests/test_hybrid_board_assets.py -v` -> **7/7 OK** (exit `0`).
    - `python3 -m unittest -v Tests/test_hybrid_rootfs.py -k BoardAssets` -> **1/1 OK** (`test_verify_staged_bundle_checks_board_assets_consistency`, exit `0`).
    - Real-device/fresh-install staging & `E5RT` loading of `22H390` `H11.e5` bundles remain **unverified** (and depend on Layer 2 for execution).
- **Task 9(b) BLOCKED ON NON-TRIVIAL 2-PHASE ABI REWRITE (declined partial kernel shim):**
  - Completed field-level RE recorded in §2.2 above (`sel 0/2/3/7/8/9/10` + `DirectPathClient`). No `KernelHybridANEABIResolver.swift` created because `ProgramCreate`/`ProgramCreateInstance` switched from 1-phase `0xb2738` inline output to 2-phase `0xe8` + variable slab (`sel 2/3`, `sel 8/9`), `ProgramCreateInstance` input grew `16x` (`0x1af98 -> 0x1ac918`), `DeviceOpen` added 7+ fields (`0x60 -> 0x88`), `GetStatus` grew `4x`, and `DirectPathClient` added `sel 9/10`.
- **Addendum (`22H390` `ANEServices.framework` extracted via #42 cryptex path, `mnt22-cry` ejected cleanly):**
  - `22H390` `ANEServices` (`348 KB`, `256` exports) vs `24B156` (`798 KB`, `856` exports): every core entry point is a **1:1 rename** from `_H11ANE*` (`22H390`) to `_ANEServices*` (`24B156`) — `CheckPrivilegedVMAccess`, `Device{Open,Close,UpdateParameters}`, `Program{CancelAllRequests,ChainingPrepare,ChainingSetActiveProcedure,CompleteAllRequests,Create,CreateNewInstance,Destroy,InputsReady,MemoryMapRequest,MemoryUnmapRequest,OutputSetEnqueue,Prepare,ProcessRequestDirect,Stop}`, `SessionHintRequest`, and `InitializePlatformServices`.
  - `otool -L` diff shows only one new link in `24B156` (`RunningBoardServices.framework`); `24B156` additionally exports `Program{Map,Unmap}MutableWeightsBuffer` and `ZinComputeProgramRT*` helpers.
  - This confirms a **userland `l8anebridge` / `_ANEServices*` <-> `_H11ANE*` translator** (loading/wrapping `22H390` `ANEServices` speaking `8.600.6` natively, without modifying XNU `AppleH11ANEInterface`) is the cleanest long-term Layer 2 architecture for the next round.
