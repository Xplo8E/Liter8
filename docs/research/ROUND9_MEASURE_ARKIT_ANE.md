# Round 9 — `Measure` / ARKit / ANE: `H11ANEInUserClient` ABI, `H11.e5` container, and `SISceneUnderstanding` model source

- **Date:** 2026-12-21
- **Agent:** `measure-arkit-ane` (research slice, read-only)
- **Repo HEAD:** `289f2d7`
- **Device class:** iPhone XS Max (`D331p`, A12 / `h11`), `24B156` (iOS 27.2.1) userland on `22H390` (iOS 18.7.12, `xnu-11417.140.69.706.66`) kernel/SEP
- **Method:** host-only static analysis of the two `AppleH11ANEInterface` KEXTs (`ipsw kernel extract`, `ipsw macho disass`), `24B156` dyld shared cache images (`ANEServices`, `AppleNeuralEngine`, `SceneIntelligence`, `Espresso`, `ARKitCore`), `22H390` root DMG, and read-only `tools/sshdev` checks of the live device. No device writes. No repo code changed.

Rounds 7 and 8 are referenced as
[`2026-12-19-hybrid27-round7-ane-espresso-arkit.md`](2026-12-19-hybrid27-round7-ane-espresso-arkit.md) and
[`ROUND8_MEASURE_ARKIT.md`](ROUND8_MEASURE_ARKIT.md).

---

## 1. Headline conclusions

| # | Question | Answer | Confidence |
| --- | --- | --- | --- |
| Q1 | `H11ANEInUserClient` selector counts / ABI diff | `22H390`: **50** selectors, no `scalarInputCount` on any selector, only `sel 0..8` use struct buffers. `24B156`: **16** slots, `11` populated, `sel 0,2,3,4,5,6,7,8,9` are struct methods, `sel 10` is `{stIn=0x10, stOut=0x18}`. `sel 0` grew `0x60 -> 0x88`. `sel 2/3` were merged from a `1-scalar-in/0x948-in + 0x28-out` pair into a `0x20-in` `DoProgramCreate` + `PopulateProgramOutput` pair. | Verified by disassembly |
| Q2 | `ANEServices` caller ABI | `24B156` `ANEServicesDeviceOpen` passes exactly `w0=0 (sel 0), w1=0, x2=input, w3=0x88, x4=input, x5=&0x88`. That is the only hard failure: `22H390` `H11ANEInUserClient sel 0` rejects anything below `0x60`, but copies exactly `0x60` bytes and returns the `0x60`-byte struct. | Verified |
| Q3 | `H11.e5` version mismatch | **Not a format mismatch.** Both the 18.7 `H11.e5` and the 27-native `H12.e5` use the same E5 flatbuffer root (`__build_info__` / 10 build records / 6 main entries / 4 op entries). The difference is the embedded `espresso-version` (`3406.3.1` vs `3605.3.2`), `espressoc-component-ANEHostCompiler` (`8.5.4` vs `10.205.4`), and `espressoc-component-MILHost` (`3405.2.1` vs `3605.1.1`). The 18.7 `H11.e5` was compiled by the `iOS18.7` toolchain for `-p H11,H11G`; the 27 bundle is `-p H12`. | Verified by flatbuffer parse |
| Q4 | Where `SISceneUnderstanding` loads its model | `-[SISceneUnderstanding initMLNetworkWithComputeEngine:]` (`0x2a870050c`) calls `+[SIMSceneUnderstanding compiledModelPath]` (`0x2a8713bc0`) and appends `"model.espresso.net"`. `compiledModelPath` is `[NSBundle <bundle> pathForResource:kSIMSceneUnderstandingNetworkName = @"SceneSegmentationLegacy" ofType:@"mlmodelc"]`. The model is therefore **`SceneIntelligence.framework/SceneSegmentationLegacy.mlmodelc`**, a pure-Espresso CPU/MPS network. It is **not** an `h11/` or `h12/` E5 bundle. | Verified by disassembly + cfstring/global reads |
| Q5 | Bridge feasibility | A faithful bridge is **not** implementable as a small interposer like `IOSurfaceTransaction`. `sel 2/3` and `sel 8/9` changed from one-phase inline fixed buffers to two-phase header + variable slab. `ProgramCreateInstance` input grew from `0x1af98` to `0x1ac918` (`16.1x`). `GetStatus` grew `0x20 -> 0x80`. `DirectPathClient` grew from `9` to `11` selectors. | Verified by disassembly |

**The most important finding is Q4.** `Measure` aborts because `SISceneUnderstanding` cannot load
`SceneSegmentationLegacy.mlmodelc`, which is a pure Espresso network with **no ANE segment at all**
(`main/segment_0__cpu/...` in every `H11.e5` on the system, and no `__ane` op in the legacy net JSON).
Fixing `H11ANEInUserClient` would not fix `Measure` on its own.

---

## 2. Evidence

### 2.1 Tooling and inputs

| Input | Path | Notes |
| --- | --- | --- |
| `22H390` KEXT | `firmware-research/22H390/slices/slice3/survey-d331p/kernelcache.release.iPhone11` -> `ipsw kernel extract com.apple.driver.AppleH11ANEInterface` | `8.600.6`, `1,036,872` B, base `0xfffffff0073a37c0` |
| `24B156` KEXT | `firmware-research/24B156/cryptex-sys/extracted/kernelcache.release.iphone12` -> `ipsw kernel dec` -> `ipsw kernel extract` | `10.102.4`, `1,926,264` B, base `0xfffffff007468c50` |
| `24B156` DSC | `/Volumes/RaveB24B156.D421D431SystemCryptex/System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64e` | `ipsw dyld extract <name> --slide` |
| `22H390` root DMG | `/Volumes/CrystalUpdate22H390.D321D331OS` (`OS.dmg` from `22H390/work/rootfs`) | read-only mount |

`AppleH11ANEInterface` has **no symbol table** in either kernelcache (`nsyms = 0`, `strsize = 8`), so
selector tables were located by scanning for the dispatch-install pattern
`adrp x3, <table> ; add x3, x3, #imm ; mov w4, #count ; mov x5, x0 ; mov x6, #0 ; b <dispatch>`.
Function names in this report come from the adjacent `os_log` format strings and role strings in
`__cstring`, not from symbols.

### 2.2 Q1: `H11ANEInUserClient` dispatch tables (verified)

`IOExternalMethodDispatch2022` is `40` bytes:
`{IOExternalMethodAction action; uint32_t checkScalarInputCount; uint32_t checkStructureInputSize; uint32_t checkScalarOutputCount; uint32_t checkStructureOutputSize; uint32_t allowedDirection; uint32_t reserved[3];}`.
Only the first five fields are non-zero in these images.

#### `22H390` (`8.600.6`), table `0xfffffff007b9b628`, count `50`, installed at `0xfffffff008daa3d4`

`sel 0..8` (all other selectors are scalar-only):

| Sel | `sIn` | `stIn` | `sOut` | `stOut` | Role (from `__cstring`) |
| ---: | ---: | ---: | ---: | ---: | --- |
| 0 | 0 | `0x60` | 0 | `0x60` | `ANE_DeviceOpen` |
| 1 | 0 | 0 | 0 | 0 | `ANE_DeviceClose` |
| 2 | 1 | `0x948` | 0 | `0x28` | `ANE_ProgramCreate` (phase 1) |
| 3 | 0 | `0xd98` | 0 | 0 | `ANE_ProgramCreate` (phase 2) |
| 4 | 0 | `0x38` | 0 | `0x38` | `ANE_ProgramPrepare` |
| 5 | 0 | `0x38` | 0 | 0 | `ANE_ProgramUnprepare` |
| 6 | 0 | `0x10` | 0 | 0 | `ANE_ProgramDestroy` |
| 7 | 0 | 0 | 0 | `0x20` | `_ANE_ProgramCreateInstance` (phase 1) |
| 8 | 0 | `0x20` | 0 | 0 | `_ANE_ProgramCreateInstance` (phase 2) |

`sel 0` body at `0xfffffff008da81cc`:
`ldr w8,[x2,#0x38] ; cmp w8,#0x60 ; b.lo -> 0xe00002c2`, the same check for `[x2,#0x60]` (output size),
then `memcpy([x2,#0x58], [x2,#0x30], 0x60)` and `b 0xfffffff008daa3e8`. **Both buffers are exactly `0x60`.**

#### `24B156` (`10.102.4`), table `0xfffffff007de58a8`, count `16`, installed at `0xfffffff0089cbe9c`

| Sel | `sIn` | `stIn` | `sOut` | `stOut` | Role (from `__cstring`) |
| ---: | ---: | ---: | ---: | ---: | --- |
| 0 | 0 | `0x88` | 0 | `0x88` | `ANE_DeviceOpen` |
| 1 | 0 | 0 | 0 | 0 | `ANE_DeviceClose` |
| 2 | 0 | `0x20` | 0 | 0 | `ANE_DoProgramCreate` |
| 3 | 0 | `0x20` | 0 | 0 | `ANE_PopulateProgramOutput` |
| 4 | 0 | `0x38` | 0 | `0x38` | `ANE_ProgramPrepare` |
| 5 | 0 | `0x38` | 0 | 0 | `ANE_ProgramUnprepare` |
| 6 | 0 | `0x10` | 0 | 0 | `ANE_ProgramDestroy` |
| 7 | 0 | 0 | 0 | `0x80` | `ANE_GetStatus` |
| 8 | 0 | `0x20` | 0 | 0 | `ANE_DoProgramCreateInstance` |
| 9 | 0 | `0x20` | 0 | 0 | `ANE_DoProgramCreateInstance` |
| 10 | 0 | `0x10` | 0 | `0x18` | `ANE_ProgramChainingPrepare` |
| 11..15 | 0 | 0 | 0 | 0 | unpopulated |

`H11ANEInDirectPathClient` (`22H390` `0xfffffff007b9b4c0`, count `9`; `24B156` `0xfffffff007de5b28`, count `11`):

| Sel | `22H390` | `24B156` | Verdict |
| ---: | --- | --- | --- |
| 0 | `0/0x60/0/0x60` | `0/0x88/0/0x88` | incompatible |
| 1 | `0/0/0/0` | `0/0/0/0` | match |
| 2 | `1/0x948/0/0x28` | `1/0xc50/0/0x40` | incompatible |
| 3 | `0/0x28/0/0` | `0/0x28/0/0` | match (fields unverified) |
| 4 | `0/0xc20/0/0` | `0/0xc20/0/0` | match (fields unverified) |
| 5 | `1/0x828/1/0` | `1/0x828/1/0` | match (fields unverified) |
| 6 | `0/0x828/0/0` | `0/0x828/0/0` | match (fields unverified) |
| 7 | `0/0x10/0/0x18` | `0/0x10/0/0x18` | match (fields unverified) |
| 8 | `0/0x20/0/0` | `0/0x20/0/0` | match (fields unverified) |
| 9 | — | `0/0x208/1/0` | added in `24B156` |
| 10 | — | `1/0/0/0` | added in `24B156` |

#### Field-level evidence for the incompatible selectors

- **`sel 0` (`DeviceOpen`)**, `24B156` body `0xfffffff0089ccf58`:
  - rejects when `[x2,#0x38] < 0x88` or `[x2,#0x60] < 0x88` (`0xfffffff0089cd01c..0x30`, `kIOReturnBadArgument`);
  - copies `0x88` bytes (`ldp q0,q1..q6,q7` + `ldr x9,[x9,#0x80] ; str x9,[x8,#0x80]`, `0xfffffff0089cd03c..0x60`).
  - The `22H390` body copies only `0x60` bytes and never touches `+0x60..+0x88`.
- **`sel 2/3` (`DoProgramCreate` / `PopulateProgramOutput`)**: `24B156` `sel 2` reads `[x1,#0x8]` and requires `0xd88`, and reads `[x1,#0x18]` and requires `0xe8` (`0xfffffff0089cd260..0x78`). On mismatch it logs
  `"[ERROR] %s: %s: ANEUserClient::%s: invalid argument, inputSize: %llu, expected: %lu, outputSize: %llu, expected: %lu\n"` and returns `0xe00002c2`. `22H390` `sel 2` instead checks `scalarInputCount == 1`, `structureInputSize == 0x948`, `structureOutputSize == 0x28`; `22H390` `sel 3` takes a single `0xd98`-byte struct with `outPtr` at `[x1,#0x10]` and tail-calls `ANE_ProgramCreate` (`0xfffffff008daa8e0`).
- **`sel 4` (`ProgramPrepare`)**: `24B156` `0xfffffff0089cd5ac` requires `stIn/stOut >= 0x38` and copies `0x38` bytes (`0xfffffff0089cd5cc..0xe0`) into `[x19,#0x58]`, then calls `ClientDevice::ProgramPrepare`. `22H390` sizes match.
- **`sel 7` (`GetStatus`)**: `22H390` returns `0x20`, `24B156` returns `0x80`.
- **`sel 8/9` (`DoProgramCreateInstance`)**: `24B156` accepts `0x20` and internally builds the `0xe8` header plus a variable slab. `22H390` `_ANE_ProgramCreateInstance` reads the `0x20` struct.

### 2.3 Q2: `ANEServices` / `AppleNeuralEngine` / `aned` callers

`nm -a` on `24B156` `ANEServices` exports (`767` text symbols) include `_ANEServicesDeviceOpen`,
`_ANEServicesProgramCreate`, `_ANEServicesProgramCreateNewInstance`, `_ANEServicesProgramDestroy`,
and `_ANEServicesProgramPrepare`. The `_H11ANE*` names no longer exist.

`ANEServicesDeviceOpen` (`0x2536721a4`) -> `ANEServicesDevice::ANEDeviceOpen` (`0x253674230`):

```text
0x253674328:  mov  w8, #0x88
0x25367432c:  str  x8, [sp, #0x88]        ; out size
0x253674330:  add  x5, sp, #0x88         ; &outputStructCnt
0x253674334:  mov  w1, #0                 ; selector 0
0x253674338:  mov  x2, x22               ; input struct
0x25367433c:  mov  w3, #0x88             ; inputStructCnt
0x253674340:  mov  x4, x22               ; output struct (same buffer)
0x253674344:  bl   0x2580a79b0           ; IOConnectCallStructMethod
```

Against `22H390`, `IOConnectCallStructMethod(conn, 0, in, 0x88, out, &0x88)` fails in
`IOExternalMethodDispatch`'s structure-size check (`0x88 != 0x60`) with `kIOReturnBadArgument`
(`0xe00002c2`) before `ANE_DeviceOpen` runs. That is the direct cause of `0` `H11ANEInUserClient`
nodes and `DevicePowerState=0`.

Post-open reads in the same function: `[x22,#0x79]` -> `[x19,#0x3c]`, `[x22,#0x7a]` -> `[x19,#0x3d]`,
`[x22,#0x80]` used as a port/dispatch pointer (`0x2536743b4..0x3d4`). None of these offsets exist in
the `22H390` `0x60`-byte output.

Live device (read-only, current session): `ioreg -r -c H11ANEInUserClient` returns `0` nodes,
`H11ANEIn` has `"IOPowerManagement" = {"DevicePowerState"=0,"CurrentPowerState"=0,...}` and
`"FirmwareLoaded" = Yes`, and `DeviceProperties` reports `ANEDevicePropertyTypeANEArchitectureTypeStr="h11"`.
`/rootfs/System/Library/PrivateFrameworks/ANEServices.framework/` and `AppleNeuralEngine.framework/`
contain only `Info.plist` and `_CodeSignature`, so the implementation is served from the `24B156` shared cache,
which is consistent with the statically analysed `24B156` images.

`aned` (`/usr/libexec/aned`) is running on the device but links `AppleNeuralEngine -> ANEServices`.

### 2.4 Q3: `H11.e5` container comparison

Parsed as an E5 flatbuffer: `root table {0: <vector>, 1: <vector>, 2: <vector>, 3: <vector>}`.
Field `1` holds `__build_info__`-style string tables. Field `3` holds the build-info metadata key/value tables.

| Attribute | 18.7 donor `h11/PersonSegmentation_h11.bundle/H11.bundle/H11.e5` | 27-native `h12/.../H12.e5` (`24B156`) | 27-compiled `H11.e5` (`e5bundlecache`, VAD) |
| --- | --- | --- | --- |
| Size | `6,816` B | `6,920` B | `5,232` B |
| Root table fields present | 4 | 4 | 4 |
| Field 1 entry count | `10` | `10` | `6` |
| Field 3 entry count | `4` | `4` | `4` |
| `espresso-version` | `3406.3.1` | `3605.3.2` | absent |
| `espressoc-version` | `8.5.4` | `10.205.4` | absent |
| `espressoc-component-MILHost` | `3405.2.1` | `3605.1.1` | absent |
| `compilation-command` target | `-p H11,H11G`, `iOS18.7.xctoolchain` | `-p H12`, `iOS27.2.xctoolchain` | `/private/tmp/.../VAD.mlmodelc/model.mil` |
| `on-device-compilation` | `false` | `false` | `false` |

Reading: the container schema is **the same** in 18.7 and 27. The difference is the *compiler
generation* recorded inside it, and the fact that the 18.7 bundle was built for `H11,H11G` while 27
ship only `H12`. The `e5bundlecache` entries are a different shape entirely: `main/segment_N__cpu/`
Espresso manifests plus `main/segment_M__ane/net.anehash`, generated on-device from the `MobileAsset`
`.mil` sources. They are not equivalent to the shipped E5 bundles.

Note: `net.hwx` inside both the `h11/` and `h12/` bundles is an ANE Mach-O-like container
(magic `0xbeefface`, `cputype=0x80`) whose `cpusubtype` is `1` (`h11`) in the 18.7 tree and `3` (`h12`)
in the 27 tree. The `H11` `net.hwx` is therefore architecture-correct; only the `.e5` compiler
metadata is 18.7-generation.

### 2.5 Q4: where `SISceneUnderstandingAlgorithm` loads its model

Call chain recovered from `24B156` `SceneIntelligence` (DSC, slid):

1. `-[SISceneUnderstandingAlgorithm initWithInputResolution:andComputeEngine:]` (`0x2a870df88`)
   builds an instance via `objc_msgSend` on class `SISceneUnderstanding` (`__got 0x2d0d1acb0`), storing `initWithComputeEngine:`.
2. `-[SISceneUnderstanding initWithComputeEngine:]` (`0x2a8700420`) calls
   `-[SISceneUnderstanding initMLNetworkWithComputeEngine:]` (`0x2a870050c`).
3. `initMLNetworkWithComputeEngine:`:
   - `[x8,#0xc38]` -> `_OBJC_CLASS_$_SIMSceneUnderstanding`;
   - `objc_msgSend(..., "compiledModelPath")` -> `0x2a8713bc0`;
   - `stringByAppendingPathComponent:` with `"model.espresso.net"` (`__cstring 0x2a87a018`);
   - `espresso_create_context` (`0x2b00a2b00`) and `espresso_create_plan` (`0x2b00a2b10`);
   - `espresso_network_add_net_from_file` (`0x2b00a2b90`) on that path.
4. `+[SIMSceneUnderstanding compiledModelPath]` (`0x2a8713bc0`):
   ```text
   adrp x8, 0x2d0071000 ; ldr x19,[x8,#0x9e8]      ; __got: NSBundle class
   bl   0x2b009da20                               ; [NSBundle class]
   bl   0x2b0001240                               ; +[NSBundle bundleForClass:]
   adrp x8, 0x2d0071000 ; ldr x0,[x8,#0xca8]       ; __got: NSString class
   adrp x8, 0x2db0ef000 ; ldr x2,[x8,#0xca0]       ; _kSIMSceneUnderstandingNetworkName
   bl   0x2b0002610                               ; -[NSBundle pathForResource:ofType:]
   ```
5. `_kSIMSceneUnderstandingNetworkName` (`0x2db0efca0`) resolves to `"SceneSegmentationLegacy"` in
   `24B156` `SceneIntelligence` `__DATA_DIRTY,__data`. The type argument is `"mlmodelc"` (`__cstring 0x2a87ad3b8`).

Therefore the model is
`/System/Library/PrivateFrameworks/SceneIntelligence.framework/SceneSegmentationLegacy.mlmodelc/model.espresso.net`.

**Round 8's open question is answered: it is not `h11/`, not `h12/`, and not the E5 cache.**

Evidence that this network does not use the ANE:

- `SceneSegmentationLegacy.mlmodelc` contains `model.espresso.net`, `model.espresso.shape`, and
  `model.espresso.weights` only (`4,094,480` B weights). SHA-256 of all three files is **identical**
  between `22H390` and `24B156` (first 16 hex: `fbff6dca8d7475f5`, `82d00f150f294acd`, `807e409eb7f49160`).
- The `model.espresso.net` JSON is a plain layer list (`MobilePSPNet/MobilenetV2/...`, `convolution`,
  `blob_biases`, `W_U8`, `lut_to_float32`) with no ANE-specific keys.
- The 18.7 `H11.e5` for this network (from the system E5 cache) contains only
  `main/segment_0__cpu/model.espresso.net` (plus shape/weights). There is no `segment_*__ane/`.

So the `Measure` abort is `SceneSegmentationLegacy.mlmodelc` failing to load on Espresso, and the
`h11/` tree that was copied in on 2026-12-20 08:26 feeds `SIPersonDetectorAlgorithm` /
`SIPeopleSegmentationAlgorithm` / `SISceneSegmentationAlgorithm`, not `SISceneUnderstanding`.
This is consistent with Round 8's observation that `Measure` still aborted after `h11/` was added.

`-[ARSISemanticSegmentationTechnique _prepareOnce:]` (`ARKitCore`, `0x2c3531b54`) is the consumer:
`sel 0x58` (`_sceneUnderstandingAlgorithm`) is created at `0x2c3531bbc`; the failure branch logs
`"%{public}@ <%p>: SISceneUnderstandingAlgorithm could not be initialized!"`
(`0x2c3531e50` -> `0x2c3531fac`) and reaches `_ARSkipCrashOnCrash`, `_ARInternalOSBuild`, then `abort()`
at `0x2c35321a0`. A second, parallel branch handles `SISceneSegmentationAlgorithm` (`0x55`) at
`0x2c35320c4..0x2c3532148`. The abort is shared: either algorithm returning `nil` kills the app on a
release build.

### 2.6 Q5: bridge feasibility vs the `IOSurfaceTransaction` precedent

| | `IOSurfaceTransaction` bridge (`KernelHybridIOSurfaceTransactionResolver`) | `H11ANEInUserClient` bridge |
| --- | --- | --- |
| Nature of change | **Additive**: `22H390` has `sel 0..56` / `trap 0..9`; 27 adds `sel 57..59` / `trap 10..12` | **Rewrite**: identical selector numbers changed meaning, size and phase count |
| Existing ABI kept | All stock selectors untouched | `sel 0`, `2`, `3`, `7`, `8`, `9`, `10` all changed |
| Data movement | Fixed-size copyout of `24`-byte entries into a caller buffer | `ProgramCreateInstance` input `0x1af98 -> 0x1ac918` (`+1,644,928` B), `ProgramCreate` output `0xb2738` inline -> `0xe8` header + `numProcs*0xb40 + (numInputs+numOutputs)*0x294` slab |
| Pointer setup | none | `ANEProgramCreateArgsOutput_SetupPointers` rewrites internal array pointers inside the slab |
| Size | `3,103` lines Swift + tests | Larger, and needs a full semantic model of both ANE program lifetimes |
| Risk of a partial shim | Low (new selectors only) | High (could corrupt ANE program state, crash `aned`, or wedge the ANE) |

Round 7 §2.2 already measured the two-phase rewrite. This round confirms it independently from the
`24B156` dispatch table and the `0xfffffff0089cd260` argument checks.

Options, ranked:

1. **Userland `l8anebridge` / `_ANEServices*` translator (recommended).** Round 7 found that `22H390`
   `ANEServices` (`348 KB`, `256` exports) and `24B156` `ANEServices` (`798 KB`, `856` exports) are a
   1:1 rename (`_H11ANE*` -> `_ANEServices*`) with one new link (`RunningBoardServices`) and extra
   `Program{Map,Unmap}MutableWeightsBuffer` / `ZinComputeProgramRT*` exports. A shim exporting the 27
   entry points and forwarding to a loaded 18.7 `ANEServices` would speak `8.600.6` to the kernel
   natively. `l8hybrid27.c` already interposes `IOConnectCallStructMethod` (marker-gated, pass-through
   by default) and already proves the `dlopen`-donor pattern for `AppleVideoEncoder`, so the
   architecture fits the existing design. It needs the 18.7 `ANEServices` binary staged as a donor.
2. **Complete kernel-side semantic bridge.** Requires decoding every field of the seven changed
   selectors across two generations and proving losslessness both ways. That is a multi-week reverse
   engineering effort with a high chance of a non-lossless mapping (the two-phase slab is allocated by
   the *caller* in 27 and by the *kext* in 18.7).
3. **Do nothing for ANE.** `Measure` is not fixed by ANE anyway (Q4). ANE-dependent features
   (`Camera`/`Portrait`, `Vision`, `mediaanalysisd`) stay broken.

What a proper long-term fix requires for (1):

- the `22H390` `ANEServices.framework` binary staged from the `094-33029-046` cryptex;
- a 27-ABI shim exporting `_ANEServices{D eviceOpen,DeviceClose,DeviceUpdateParameters,Program*, SessionHintRequest,InitializePlatformServices,CheckPrivilegedVMAccess}` and translating into the 18.7 entry points;
- a marker-gated `DYLD_INTERPOSE` on those symbols, pass-through when the marker is absent;
- host unit tests for every translated entry point plus a device test for `ioreg -c H11ANEInUserClient` being non-empty.

No `KernelHybrid*` resolver (Swift) can do this: the mismatch is in a userland library's calls, not in kernel text.

---

## 3. What this means for `Measure`

`Measure`'s abort currently has **two independent** layers:

| Layer | Cause | Fixed by ANE bridge? |
| --- | --- | --- |
| L1 | `SceneSegmentationLegacy.mlmodelc` fails to load in Espresso (CPU/MPS, no ANE segment) | **No** |
| L2 | ANE unusable (`H11ANEInUserClient` ABI), so ANE-backed algorithms (`PersonDetector`, `PersonSegmentation`, `SceneSegmentationV9G`) also fail | Yes, partially |

The abort is shared, so L1 must be diagnosed first. The next discriminating test (under 2 minutes)
is to read the unified log around the `Measure` launch for `"Could not add espresso network"` /
`"Could not build espresso plan"` (both are `SceneIntelligence` strings at `0x2a87b3114` and nearby)
and for `"Failed to get e5rt main function metadata with e5Path="`, which distinguishes an Espresso
plan failure from an E5RT bundle failure.

The `H11.e5` container is **not** the L1 cause: `SISceneUnderstanding` never opens an `.e5`.

---

## 4. Not verified

- Whether the 27 `E5RT` accepts the 18.7 `H11.e5` bundles at runtime. The static comparison (§2.4)
  shows the container schema is unchanged, but the compiler generation differs, and no load was attempted.
- Whether `SceneSegmentationLegacy.mlmodelc` fails because of the ANE-less plan, an Espresso version
  mismatch, or a missing op. The unified-log check above is the smallest next step.
- Whether a userland `l8anebridge` would be accepted by the 27 `E5RT` / `ANECompilerService` entitlement (`com.apple.ane.iokit-user-access`) and sandbox after the donor load. The `24B156` `aned` and `ANECompilerService` do hold these entitlements, but the donor `ANEServices` binary is unsigned for 27 and would need its own validation.
- Field-level layouts of the selectors whose `stIn/stOut` still match (`sel 1, 4, 5, 6`, `DirectPath 3..8`).
- Whether any ANE-backed app works today. Only `Measure`'s crash stack and `ioreg` were checked.

---

## 5. Repo files (for a future implementation, not changed now)

| File | Would change |
| --- | --- |
| `device/hybrid27fix/l8hybrid27.c` + `README.md` | Add `l8anebridge` interposition of `_ANEServices*` symbols (option 1) |
| `scripts/hybrid_board_assets.py` | `h11` asset staging is already present (`ane_arch="h11"`, `SceneIntelligence.framework/h11`, `ImagingNetworks/*.H11.*`) |
| `docs/research/ROUND8_MEASURE_ARKIT.md` | Update §5 "Not verified": `SISceneUnderstanding` model source is now resolved |

No code was modified in this round.

---

## Verdict

**PASS** — all five investigation items were answered with disassembly, flatbuffer, hash or live-device evidence, and the Round 8 open question (`SISceneUnderstanding` model source) is resolved: it is `SceneIntelligence.framework/SceneSegmentationLegacy.mlmodelc`, not an `h11`/`h12` E5 bundle.
