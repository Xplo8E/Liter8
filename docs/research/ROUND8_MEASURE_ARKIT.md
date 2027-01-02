# Round 8 — `Measure` / ARKit root cause on the hybrid iOS 27 device

- **Date:** 2026-12-20
- **Mode:** read-only SSH from the repo root (`tools/sshdev`), read-only host IPSW mounts, no device writes
- **Device class:** iPhone XS Max (`D331p`, A12 / `h11`), `24B156` (iOS 27.2.1) userland on `22H390` (iOS 18.7.12) kernel/SEP
- **Paths:** device paths are shown through the RootHide view (`/rootfs/...` = what the process sees as `/`)

---

## 1. Summary

`Measure` does not "fail to launch". It launches, gets through UIKit, Metal, SceneKit, camera-session
setup and ARKit session creation, and then **aborts inside `ARKitCore` while preparing the semantic
segmentation technique**. This is a crash, not a hang and not a missing app.

Two independent facts matter:

1. `-[ARSISemanticSegmentationTechnique _prepareOnce:]` logs
   `SISceneUnderstandingAlgorithm could not be initialized!` and then, **on a non-internal OS
   build, calls `abort()` directly** (it only raises a recoverable error on internal builds). Any
   single model-init failure therefore kills the whole app.
2. The ANE is not usable in this userland at all (`0` `H11ANEInUserClient` nodes,
   `DevicePowerState=0`), and `SceneIntelligence`'s model init goes through Espresso/E5RT on the ANE.
   This is the pre-existing `RC-1` from
   [`2026-12-19-hybrid27-round7-ane-espresso-arkit.md`](2026-12-19-hybrid27-round7-ane-espresso-arkit.md).

The `h11/` model tree **is now present** on the device (it was copied in on 2026-12-20 08:26 from the
18.7 donor), and `Measure` **still aborts afterwards**. So `RC-3` ("missing `h11`") is no longer the
active cause by itself.

---

## 2. Evidence

### 2.1 App and framework inventory

| Item | Observation |
| --- | --- |
| App | `/Applications/Measure.app` (same tree also visible at `/rootfs/Applications/Measure.app`), binary `Measure`, `5,280,704` B, Mach-O arm64e |
| `Info.plist` | `CFBundleIdentifier=com.apple.measure`, `MinimumOSVersion=27.2`, `DTPlatformVersion=27.2`, `DTSDKName=iphoneos27.2.internal`, `CFBundleRequiredCapabilities=["arkit"]` |
| Linked (relevant) | `ARKit.framework`, `ARKitUI` (via `AssetViewer`), `CoreMotion`, `Metal`, `MetalKit`, `MetalPerformanceShaders`, `SceneKit`, `SpriteKit`, `Vision`, `CoreVideo`, `IOSurface`, `MeasureFoundation`, `CameraUI`, `CoreAppleCVA` |
| Entitlements | `com.apple.private.tcc.allow` = `kTCCServiceCamera`, `kTCCServicePhotos`; `com.apple.camera.iokit-user-access`; `platform-application`; `com.apple.private.security.system-application` |
| `ARKit.framework` | Only `Info.plist` + `_CodeSignature` on disk. The binary is served from the dyld shared cache. Same for `ARKitFoundation`, `ARKitDaemon`. `ARKitCore` is a real file under `/System/Library/SubFrameworks/ARKitCore.framework/` |

### 2.2 Crash reports (8, all identical)

`Measure-2026-12-19-180520{,.000}.ips`, `180522`, `Measure-2026-12-20-094555`, `100516`, `101153`,
`103506`, `103659` under
`/rootfs/private/var/containers/Shared/SystemGroup/systemgroup.com.apple.osanalytics/DiagnosticReports/`.

```text
exception:     EXC_CRASH / SIGABRT, termination "Abort trap: 6"
asi:           libsystem_c.dylib: abort() called
faultingThread queue: com.apple.arkit.technique.prepare
  libsystem_kernel.dylib  __pthread_kill
  libsystem_pthread.dylib pthread_kill
  libsystem_c.dylib      abort
  ARKitCore              -[ARSISemanticSegmentationTechnique _prepareOnce:]+1616
  ARKitCore              -[ARMLImageProcessingTechnique prepare:]+144
  ARKitCore              -[ARParentTechnique prepare:]+228   (x2)
  ARKitCore              -[ARParentTechnique prepare:]+376
  ARKitCore              __53-[ARSession _updateSessionWithConfiguration:options:]_block_invoke
  libdispatch            _dispatch_workloop_worker_thread
```

- Loaded at crash time: `ARKitCore`, `ARKitUI`, `CoreMotion`, `Metal`, `AGXMetalA12`, `SceneKit`,
  `AppleCV3D`, `UIKitCore`, plus the jailbreak injection set (`lhook`, `l8hybrid27.dylib`,
  `roothideinit`, `libinjector`, `libroothide`, `libellekit`, `libroot`, `SpeedAds2k26`).
- No `ARKitDaemon`, no `SceneIntelligence`, no `AppleNeuralEngine` image is listed. The abort happens
  before any of them is mapped in this process.
- Process lifetime is ~3 s (`procLaunch` 10:36:56.79 → `captureTime` 10:36:58.47). No camera frame
  is involved: this is `_prepareOnce:`, not the per-frame path.

### 2.3 Static read of the abort site (`ARKitCore` from the `24B156` DSC)

Disassembly of `-[ARSISemanticSegmentationTechnique _prepareOnce:]` (image offset `0x8a1a4` = the
crash PC):

```text
...  error log: "SISceneUnderstandingAlgorithm could not be initialized!"
bl   _ARInternalOSBuild
cbz  w0, 0x...21a0          ; release build  -> falls through to the abort call
mov  x0, x20
bl   _ARAbortWithError     ; internal build -> recoverable
...
0x...21a0: bl <abort>       ; <- the reported frame (+1616 is the return address)
```

So on a **release** OS build ARKit hard-aborts when the SceneUnderstanding algorithm returns `nil`.
`_ARInternalOSBuild` is a one-time `Gestalt`-style check against `com.apple.ARKit`.

### 2.4 On-device log text (unified log datastore)

`/rootfs/var/db/diagnostics/Persist/00000000000000f6.tracev3` and `...f7.tracev3` (10:03 and 10:11,
i.e. exactly around the 10:05 / 10:11 crashes) contain, from process `Measure`:

```text
ARKit Crash: SISceneUnderstandingAlgorithm could not be initialized!
```

They also contain, from `192.168`-adjacent Vision work:
`Could not build inference plan - ANECF e: failed to load model file /System/Library/Frameworks/Vision.framework/anodv5_drop1_8b.espresso.net ER=createProgramForModel:...`
That is a second, independent ANE model-load failure in the same userland.

### 2.2b `SceneIntelligence` model plumbing (static)

- `SceneIntelligence` in `24B156` uses the **E5RT** backend: `SIBaseNetworkE5RT`, `_loadPrecompiledModel:operation:`,
  and 49 undefined `e5rt_*` symbols (`e5rt_execution_stream_operation_create_precompiled_compute_operation`,
  `e5rt_buffer_object_create_from_iosurface`, ...). It still links `Espresso` and `AppleNeuralEngine`.
- E5RT **is present**: `e5rt_*` exports are in DSC subcaches `dyld_shared_cache_arm64e.05/.09/.13`, and
  `Espresso` carries E5 support (`E5Bundle` strings). So this is not a missing-dylib problem.
- `SceneIntelligence` has a `SISupportANE` gate and the string
  `ANE is not available on this device. Initializing by MPS instead`, plus `--e5-require-ane-resident=strict`.
- Model directories are chosen by architecture. `_ANEDeviceInfo.aneArchitectureType` is read at runtime
  (`NULL aneArchitectureType string from _ANEDeviceInfo`), and the live `H11ANE` reports
  `TypeANEArchitectureTypeStr="h11"`.

### 2.5 Model tree state

| Path | State |
| --- | --- |
| `/System/Library/PrivateFrameworks/SceneIntelligence.framework/h11/` | **Present.** Directory mtime 2026-12-20 08:26; inner files dated 2025-11-04 16:21 (18.7 donor). Bundles: `PersonDetector_h11`, `PersonSegmentation_h11`, `SceneSegmentationV9G_h11`, each `H11.bundle/{H11.e5, main/segment_0__ane/net.hwx}` |
| `.../h12/` | Present (27-native), same three bundle names with `H12.e5` / `H12.bundle` |
| `h11` `net.hwx` header | `ce fa ef be 80 00 00 00 01 …` → ANE magic, `cputype=0x80`, `cpusubtype=1` = **h11** (correct for A12) |
| `h12` `net.hwx` header | same magic, `cpusubtype=3` = h12 (wrong for A12) |
| `h11` `H11.e5` strings | `espresso-version 3406.3.1`, `espresso-component-ANECHostCompiler 8.5.4`, `3405.2.1`, built by `/Applications/Xcode.app/.../iOS18.7.xctoolchain/usr/local/bin/espressoc_host` |
| `24B156` `e5rt` cache | `/var/mobile/Library/Caches/com.apple.e5rt.e5bundlecache/24B156/…/H11.bundle/H11.e5` exists for Siri/MobileAsset models → the 27 E5RT **can** produce H11 bundles |

The `h11` files are byte-for-byte 18.7-era artifacts (18.7 toolchain, 18.7 espresso versions) copied
into a 27 framework. They are the right *architecture*, not necessarily the right *format version*.

Note also: neither `h11/` nor `h12/` contains a `SceneUnderstanding` bundle, while the failing
algorithm is `SISceneUnderstanding`. Where that model is loaded from could not be resolved statically
(see §5).

### 2.6 Services, sensors, permissions

| Check | Result |
| --- | --- |
| `com.apple.arkitd` | Plist + `/usr/libexec/arkitd` present; MachServices `com.apple.arkit.service.{control,geoTracking,location}` registered; `RunAtLoad=false`, `state=not running`, `runs=0`, `last exit (never exited)` — normal on-demand daemon, **not** the cause |
| ANE | `H11ANE` (`com.apple.driver.AppleH11ANEInterface`) active, `FirmwareLoaded=Yes`, but `IOPowerManagement = {DevicePowerState=0, CurrentPowerState=0}` and **`0` `H11ANEInUserClient` nodes**. `aned` is running (`runs=9`), but no user client is open |
| CoreMotion / locationd | `locationd` running and emitting motion-state, pedometer, AOP-log lines; `KernelHybridDevMotionResolver` is wired in `boot-hybrid-sep`; no `Bad device motion report` text in the log store |
| TCC | `TCC.db` has only `kTCCServiceUbiquity` for `com.apple.measure`. No camera denial. The app is entitled for camera and is a platform app, so this is not the failure |
| `gsc.arkit` | Installed (`gsc.arkit 1`, a virtual package with no files). The capability is advertised; `Measure` is not blocked at launch |
| GPU / Metal | `AGXMetalA12` loads in the crashing process; SceneKit render queue threads are alive and idle. Camera, Photos, Weather and graphics work, so the GPU basics are proven |

### 2.7 Timeline

- 2026-12-19 18:05: three crashes (`h11/` absent then, per Round 7).
- 2026-12-20 08:26: `h11/` copied from the 18.7 donor into `SceneIntelligence.framework/`.
- 2026-12-20 09:45, 10:05, 10:11, 10:35, 10:36: **five more crashes, identical stack.**
  Adding `h11/` did not fix it.

---

## 3. Ranked causes

### C1 (P0, high confidence) — ANE is unusable, so the model cannot be loaded

- **Evidence:** `0` `H11ANEInUserClient`, `DevicePowerState=0`; Vision also fails with
  `failed to load model file …anodv5_drop1_8b.espresso.net ER=createProgramForModel`; the
  `AppleH11ANEInterface` user-client ABI drift is documented in Round 7 (`RC-1`).
- **Mechanism:** `SISceneUnderstanding` creates an Espresso/E5RT context and program on the ANE.
  `ANE_DeviceOpen`/`ProgramCreate` return an error, the network is `nil`, the algorithm init returns
  `nil`, ARKit logs the "could not be initialized" line, and on a release build it aborts.
- **Discriminating test:** run any other ANE-backed consumer that does *not* go through ARKit (e.g. Photos
  subject lift, or `espressoc`-free `Vision` animal-face detection) and check for the same
  `createProgramForModel` failure while `ioreg -c H11ANEInUserClient` stays empty. If ANE models fail
  everywhere, this is the cause.

### C2 (P1, medium confidence) — 18.7-era `H11.e5` bundles are rejected by the 27 E5RT

- **Evidence:** the installed `H11.e5` files were produced by `iOS18.7` `espressoc_host` 8.5.4
  (espresso 3406.3.1); the 27 E5RT recompiles H11 bundles into
  `com.apple.e5rt.e5bundlecache/24B156/...`. A `.e5` is a versioned container, and the E5RT
  loader checks metadata (`Failed to get metadata for E5 Bundle`, `invalid model bundle`).
- **Mechanism:** even with a working ANE, the precompiled 18.7 program may be rejected and need a
  recompile that this userland cannot do for `h11` (Round 7 `RC-2`).
- **Discriminating test:** compare the e5 header/version fields of an 18.7 `H11.e5` against a
  24B156-compiled `H11.e5` from the e5bundlecache, and check whether `E5RT` logs
  `Failed to get metadata for E5 Bundle` when `Measure` is launched.

### C3 (P1, high confidence) — release-build `abort()` turns a recoverable failure into a crash

- **Evidence:** §2.3 disassembly: `_ARInternalOSBuild` → `abort` on release, `_ARAbortWithError` on internal.
- **Mechanism:** even when the model fails for a benign reason (unsupported ANE, no `h11` model), the
  app dies instead of degrading to a non-semantic AR configuration.
- **Discriminating test:** none needed, the disassembly is conclusive. It explains *why the symptom is a
  crash* rather than *why the model failed*.

### C4 (P2, high confidence) — the installed `h11/` is untracked and unverified

- **Evidence:** `hybrid-overlay-manifest.json` in the work tree lists `boardAssets.categories` =
  `audio`, `camera`, `platform` only, `alreadyPresentCount=0`, `missingCount=298`. There is no `ane`
  category entry, so the `h11` tree on the device did not come from the board-asset pipeline.
- **Mechanism:** a manual copy has no hash verification, no size check, no idempotency check, and no record
  of which donor build it came from.
- **Discriminating test:** re-run the board-asset planner with `--category ane --dry-run` and diff its
  plan against the live tree.

### Ruled out

| Hypothesis | Why not |
| --- | --- |
| Missing app / framework | `Measure.app` present; `ARKit`, `ARKitCore`, `ARKitUI`, `CoreMotion`, `Metal`, `E5RT` all resolve (DSC/disk) and are loaded at crash time |
| Missing daemon | `arkitd` is an on-demand launchd job with registered MachServices; `runs=0` is expected, and the crash is before any daemon use |
| TCC / entitlement denial | No camera denial in `TCC.db`; the app holds camera entitlements and `platform-application` |
| GPU / Metal path | `AGXMetalA12` loads; render queues idle; other GPU consumers work |
| CoreMotion / gyro data | `locationd` motion and pedometer paths are live; no `Bad device motion report` text |
| `gsc.arkit` capability package | Installed; it only gates launch, and the app launches |

---

## 4. Proper fix

Ordered by cost and by what it proves:

1. **Fix the ANE user client (C1) first.** This is the same work as Round 7 `RC-1`: make `24B156`
   `ANEServices`/`AppleNeuralEngine` talk to the `22H390` `AppleH11ANEInterface` ABI (or bring a
   matching ANE stack). Until `ioreg -c H11ANEInUserClient` shows a client and `DevicePowerState` is
   non-zero, no ANE model can load and `Measure` cannot work.
2. **Then re-validate the `h11` model tree (C2/C4).** Stage `h11` through
   `scripts/hybrid_board_assets.py --category ane` instead of copying by hand, record hashes in the
   overlay manifest, and prefer bundles the 27 E5RT accepts. If the 18.7 `.e5` is rejected, the
   models must be recompiled for `h11` with the 27 tools (Round 7 `RC-2`).
3. **Only then consider a hook for C3** (interposing the abort in `ARSISemanticSegmentationTechnique`)
   purely as a *degradation* so `Measure` opens without semantic features. That is a device hook, it is
   not the root cause fix, and it is **unverified**.

### Repo files that would change

| File | Change |
| --- | --- |
| `scripts/hybrid_board_assets.py` | Already has `ane_arch="h11"` and the `ane` category roots; add manifest verification / idempotency checks for the staged `h11` tree |
| `device/sshrd_hybrid_transplant.sh` | Verify post-copy readback and hashes for `SceneIntelligence.framework/h11` subdirectories |
| `docs/research/2026-12-19-hybrid27-round7-ane-espresso-arkit.md` | Update `RC-3` status: h11 now present, crash persists |
| `device/hybrid27fix/l8hybrid27.c` | Only if the C3 degradation hook is pursued (not recommended yet) |
| `Sources/Liter8Core/Resolvers/Kernel/KernelHybridDevMotionResolver.swift` | No change: motion is not the failure |

---

## 5. Not verified

- Whether `SISceneUnderstanding`'s model comes from `h11/`, `h12/`, the e5bundlecache or somewhere else.
  No `SceneUnderstanding` bundle exists in either architecture directory, and the static cross-reference
  could not be resolved without a full Espresso disassembly.
- Whether the 18.7 `H11.e5` is accepted by the 27 E5RT (needs a device write or a working `espressoc`,
  which is absent).
- Whether the ANE would work if the user-client ABI were fixed (no hardware test was run).
- ARKit-wide vs Measure-specific: `Compass`, `Maps` and `FindingUI` also link `ARKit`, but no ARKit
  crash reports exist for them, and only `Measure` produces this stack. Since the failing code is a shared
  `ARKitCore` technique, any app enabling semantic segmentation should fail the same way, but that is
  unproven.
- The `.ips` set predates this session, and `Measure` was not launched during it.
