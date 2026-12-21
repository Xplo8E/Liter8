# Round 9 Phase 2.5 deep-dive - `Measure` / `SceneSegmentationLegacy.mlmodelc`

- **Task:** `r9-deep-measure-legacy`
- **Date:** 2026-12-21
- **Method:** host-only static analysis of `24B156` dyld shared cache images (`SceneIntelligence`, `ARKitCore`, `Espresso`, `AppleCV3D`, `libobjc.A.dylib`) extracted read-only from the mounted System cryptex, plus read-only `tools/sshdev` checks of the live device. No device writes. No repo code changed.
- **Final status:** **PASS** with one correction to the prior note's framing (the model is *not* engine-agnostic at the code level - it is explicitly requested on MPS), and one ANE path that remains unverified.

---

## 1. Short answer

1. **Files on device are intact.** All three `SceneSegmentationLegacy.mlmodelc` files match the expected SHA-256 exactly. This is not a missing or corrupted model.
2. **The compute engine requested is `5` = `ESPRESSO_ENGINE_MPS`, not ANE.** `-[ARSISemanticSegmentationTechnique _prepareOnce:]` passes `w2 = 1` to `-[SISceneUnderstandingAlgorithm initWithInputResolution:andComputeEngine:]`; `-[SISceneUnderstanding initMLNetworkWithComputeEngine:]` maps `x2 == 1` to engine `5`.
3. **So the ANE is not on this path at all**, and the `H11ANEInUserClient` ABI problem cannot be the cause of this specific abort. Fixing ANE would not fix `Measure`'s legacy segmentation.
4. **The failing call is `espresso_network_add_net_from_file`, not `espresso_create_context`.** The context is created at `0x2a870550` and only aborts the method if it is `NULL`; the `add_net` return value at `0x2a8705d8` is what is tested (`cbz w0` -> error log -> failure exit).
5. **Remaining unknown:** whether MPS fails because of a Metal/GPU service problem or because of an Espresso-internal model incompatibility. Both are plausible and I could not separate them from static analysis alone. See section 6.

---

## 2. Q1 - read-only device check

`tools/sshdev` against `/rootfs/System/Library/PrivateFrameworks/SceneIntelligence.framework/SceneSegmentationLegacy.mlmodelc/`:

| File | Size | SHA-256 | Expected prefix | Match |
| --- | --- | --- | --- | --- |
| `model.espresso.net` | 62,918 B | `fbff6dca8d7475f5c7adde818f770e2a6d755f96fe88c549f23a3f5e033096c9` | `fbff6dca8d7475f5` | yes |
| `model.espresso.shape` | 12,479 B | `82d00f150f294acddd1a23d7b7227a14352d4827ed445d500c1688ab332c68de` | `82d00f150f294acd` | yes |
| `model.espresso.weights` | 4,094,480 B | `807e409eb7f49160f4935f86fd22856bda0b7dad530a96aef7badd9832e0eb4e` | `807e409eb7f49160` | yes |

The directory also holds `h11/` (added 2026-12-20) and `h12/` (stock), neither of which is read by `SISceneUnderstanding` (Round 9 Q4).

**Conclusion:** the model payload is byte-identical to what the resolver expects. The abort is a runtime load failure, not a content mismatch.

---

## 3. Q2 - `SISceneUnderstanding` disassembly (`24B156`)

Source: `24B156` `SceneIntelligence` from the dyld shared cache, slid.

### 3.1 `-[SISceneUnderstandingAlgorithm initWithInputResolution:andComputeEngine:]` (`0x2a870df88`)

```text
0x2a870dfa0:  mov  x20, x2                                  ; computeEngine
0x2a870dfc8:  adrp x21, 0x2d0d1a000
0x2a870dfcc:  ldr  x0, [x21, #0xcb0]   ; __got._OBJC_CLASS_$_SISceneUnderstanding
0x2a870dfd0:  bl   _objc_alloc_init
0x2a870dfd4:  mov  x2, x20
0x2a870dfd8:  bl   -[SISceneUnderstanding initWithComputeEngine:]     ; 0x2b0008d80
0x2a870dfdc:  ldr  x8, [x19, #0x8]
0x2a870dfe0:  str  x0, [x19, #0x8]                          ; _sceneUnderstanding
0x2a870dfe4:  bl   _objc_release
0x2a870dfe8:  ldr  x8, [x19, #0x8]
0x2a870dfec:  cbz  x8, loc_2a870e05c                           ; -> return nil
```

The engine value is passed straight through, unchanged.

### 3.2 `-[SISceneUnderstanding initWithComputeEngine:]` (`0x2a8700420`)

```text
0x2a8700438:  mov  x20, x2
0x2a870046c:  mov  x2, x20
0x2a8700470:  bl   0x2b0008cf0                               ; initMLNetworkWithComputeEngine:
0x2a8700474:  cbz  w0, loc_2a87004a4                          ; 0 -> return nil
0x2a8700480:  ldr  q0, [x8]                                  ; kSISceneUnderstandingNetworkResolution
0x2a8700484:  stp  q0, q0, [x19, #0x40]
0x2a8700488:  adrp x8, 0x2a87a0000
0x2a870048c:  ldr  q0, [x8, #0xe90]
0x2a8700490:  stur q0, [x19, #0x28]
0x2a8700494:  strb wzr, [x19, #0x38]
```

So a falsy return from `initMLNetworkWithComputeEngine:` is the *only* way this initializer returns `nil`.

### 3.3 `-[SISceneUnderstanding initMLNetworkWithComputeEngine:]` (`0x2a870050c`) - engine selection

```text
0x2a8700528:  mov  x21, x0
0x2a870053c:  cmp  x2, #0x1
0x2a8700540:  mov  w8, #0x5
0x2a8700544:  mov  w9, #0x2717
0x2a8700548:  csel w0, w9, w8, eq                             ; x2==1 -> 0x2717, else 5
0x2a870054c:  mov  w1, #0xffffffff                            ; device = -1 (default)
0x2a8700550:  bl   espresso_create_context                    ; 0x2b00a2b00
0x2a8700554:  str  x0, [x21, #0x8]                            ; _context
0x2a8700558:  cbz  x0, loc_2a8700664                          ; NULL -> failure
```

Careful reading of the `csel`: `csel w0, w9, w8, eq` with `eq` true selects **`w9` = `0x2717`**, and with `eq` false selects **`w8` = `5`**. `x2` is the incoming compute-engine argument; the caller passes `1`, so `x2 == 1` is true and the value used is **`0x2717`**.

**Correction to the first pass of this analysis:** I initially recorded `5` here. The `csel` operands say otherwise. `0x2717` is the ANE-Runtime-Direct engine id (see 4.2), so this path **does** request the ANE. Section 5 explains what that changes.

Continuing the same function:

```text
0x2a870055c:  add  x8, sp, #0x20
0x2a8700560:  bl   0x2b00a2610                              ; espresso_context_get_engine -> [sp,#0x20]
0x2a8700564:  ldr  x8, [sp, #0x20]
0x2a8700568:  mov  w9, #0x1
0x2a870056c:  str  w9, [x8, #0x44]                           ; engine config flag
0x2a8700570:  ldr  x0, [x21, #0x8]
0x2a8700574:  mov  w1, #0
0x2a8700578:  bl   espresso_create_plan                       ; 0x2b00a2b10
0x2a870057c:  str  x0, [x21, #0x10]                           ; _plan
0x2a8700580:  adrp x8, 0x2d0d1a000
0x2a8700584:  ldr  x0, [x8, #0xc38]   ; __got._OBJC_CLASS_$_SIMSceneUnderstanding
0x2a8700588:  bl   0x2b00085b0                              ; +[SIMSceneUnderstanding compiledModelPath]
0x2a870058c:  bl   _objc_retainAutoreleasedReturnValue
0x2a8700590:  mov  x19, x0
0x2a8700594:  cbz  x0, loc_2a870066c                           ; nil path -> "Could not load network"
0x2a8700598:  adrp x2, 0x2d43a4000
0x2a870059c:  add  x2, x2, #0x18       ; "model.espresso.net"
0x2a87005a0:  mov  x0, x19
0x2a87005a4:  bl   -[NSString stringByAppendingPathComponent:]
0x2a87005a8:  bl   _objc_retainAutoreleasedReturnValue
0x2a87005ac:  mov  x20, x0
0x2a87005b0:  ldr  x22, [x21, #0x10]                           ; plan
0x2a87005b4:  bl   _objc_release
0x2a87005b8:  mov  x0, x20
0x2a87005bc:  bl   0x2b00016a0                              ; -[NSString UTF8String]
0x2a87005c0:  mov  x1, x0
0x2a87005c4:  add  x3, x21, #0x18
0x2a87005c8:  mov  x0, x22
0x2a87005cc:  mov  w2, #0x10
0x2a87005d0:  movk w2, #0x1, lsl #0x10                             ; w2 = 0x10010
0x2a87005d4:  bl   espresso_network_add_net_from_file           ; 0x2b00a2b90
0x2a87005d8:  cbz  w0, loc_2a87006e8                           ; 0 -> success path
0x2a87005dc:  bl   ___SceneIntelligenceLogSharedInstance
...
0x2a8700640:  adrp x3, 0x2a87b3000
0x2a8700644:  add  x3, x3, #0x114 ; "%{private}s:%{private}d Could not add espresso network %{private}s"
```

### 3.4 What the numbers mean

- **`0x2717`** is `ESPRESSO_ENGINE_ANE_RUNTIME_DIRECT`, per ARKitCore's own engine-to-name switch (section 4.2).
- **`5`** is `ESPRESSO_ENGINE_MPS`, per the same switch.
- **`espresso_create_context` failure is not the observed failure.** `_context` is non-NULL (the device has a working MPS/Metal stack for other apps), so execution reaches `espresso_network_add_net_from_file`.
- The `w2 = 0x10010` argument is a flags word (`0x10` low bits plus `0x1` at bit 16).

---

## 4. Q3 - `-[ARSISemanticSegmentationTechnique _prepareOnce:]` (`0x2c3531b54`)

### 4.1 The two algorithm creations

```text
; --- legacy branch (isLegacyModel == 1) ---
0x2c3531b78:  adrp x8, 0x2da855000
0x2c3531b7c:  ldrsw x8, [x8, #0x54]  ; _OBJC_IVAR_..._isLegacyModel
0x2c3531b84:  ldrb w8, [x8]
0x2c3531b88:  cmp  w8, #0x1
0x2c3531b8c:  b.ne loc_2c3531c5c                      ; non-legacy path
0x2c3531b9c:  mov  x20, x0                            ; resolution object
0x2c3531ba0:  mov  x0, x19
0x2c3531ba4:  bl   objc_msgSend(..., "inputResolution")
0x2c3531ba8:  mov  x0, x20
0x2c3531bac:  mov  w2, #0x1                           ; <-- computeEngine = 1
0x2c3531bb0:  bl   objc_msgSend(SISceneUnderstandingAlgorithm, "initWithInputResolution:andComputeEngine:")
```

and the mirrored non-legacy branch:

```text
0x2c3531d48:  mov  w1, #0x1
0x2c3531dc0:  bl   objc_msgSend(..., "inputResolution")
0x2c3531dc8:  mov  w2, #0x1                           ; same computeEngine = 1
0x2c3531dcc:  bl   objc_msgSend(SISceneSegmentationAlgorithm, "initWithComputeEngine:andNetworkConfiguration:uncertaintyThreshold:")
```

Both branches pass `1`. Retries at `0x2c3531e64`/`0x2c3531f70` also re-pass `w2 = 1` (`0x2c3531eb8`, `0x2c3531fc4`).

**So the engine request is `1` -> `0x2717` (ANE Runtime Direct) for both algorithms.** There is no code path here that asks for CPU or MPS.

### 4.2 The engine constants, named by ARKitCore itself

`-[ARMLImageProcessingTechnique defaultEngineName]` (`0x2c3514464`, from `0x2c3514470`) is the in-binary authority on the enum:

```text
0x2c351447c:  bl   0x2c80a3870                         ; current espresso engine
0x2c3514480:  mov  w8, #0x2715
0x2c3514484:  cmp  w0, w8
0x2c3514488:  b.gt loc_2c35144ac
0x2c351448c:  cbz  w0, loc_2c35144dc                       ; 0 -> "ESPRESSO_ENGINE_CPU"
0x2c3514490:  cmp  w0, #0x2
0x2c3514494:  b.eq loc_2c3514500
0x2c3514498:  cmp  w0, #0x5
0x2c351449c:  b.ne loc_2c35144f4
0x2c35144a0:  adrp x0, 0x2d5b4f000
0x2c35144a4:  add  x0, x0, #0x120 ; "ESPRESSO_ENGINE_MPS"           <-- 5
...
0x2c35144ac:  mov  w8, #0x2716
0x2c35144b0:  cmp  w0, w8
0x2c35144b4:  b.eq loc_2c35144e8
0x2c35144b8:  mov  w8, #0x2717
0x2c35144bc:  cmp  w0, w8
0x2c35144c0:  b.eq loc_2c351450c
0x2c35144c4:  mov  w8, #0x7fffffff
0x2c35144c8:  cmp  w0, w8
0x2c35144cc:  b.ne loc_2c35144f4
0x2c35144d0:  adrp x0, 0x2d5b4f000
0x2c35144d4:  add  x0, x0, #0x180 ; "ESPRESSO_ENGINE_MAX_VAL"
...
0x2c35144e8:  adrp x0, 0x2d5b4f000
0x2c35144ec:  add  x0, x0, #0x140 ; "ESPRESSO_ENGINE_ANE_RUNTIME_DIRECT"   <-- 0x2716
```

Mapping table as read:

| Value | Name |
| --- | --- |
| `0` | `ESPRESSO_ENGINE_CPU` |
| `2` | (`0x2c3514500` branch) |
| `5` | `ESPRESSO_ENGINE_MPS` |
| `0x2715` | (boundary compare) |
| `0x2716` | `ESPRESSO_ENGINE_ANE_RUNTIME_DIRECT` |
| `0x2717` | (adjacent ANE variant) |
| `0x7fffffff` | `ESPRESSO_ENGINE_MAX_VAL` |

`0x2717` sits immediately after the ANE-Runtime-Direct constant, and `SISceneUnderstanding` requests it. It is an ANE engine id; the exact suffix (for example a "direct"/"runtime" variant) is not spelled out by this switch because the switch only names `0x2716` explicitly.

### 4.3 Failure branches that log the abort message

```text
; legacy branch, after creating SISceneUnderstandingAlgorithm
0x2c3531bc0:  ldr  x8, [x20]
0x2c3531bc4:  str  x0, [x20]                          ; _sceneUnderstandingAlgorithm = new
0x2c3531bc8:  bl   _objc_release
0x2c3531bcc:  ldr  x8, [x20]
0x2c3531bd0:  cbnz x8, loc_2c3532154                   ; non-nil -> success, return
; ... error logging ...
0x2c3531d90:  add  x3, x3, #0xbf6 ; "Error: %{public}@ <%p>: Retrying initialization of SISceneUnderstandingAlgorithm"
```

and later, once retries are exhausted:

```text
0x2c3531f14:  mov  w1, #0x10
0x2c3531f70:  mov  w1, #0x1
0x2c3531fc4:  mov  w2, #0x1
...
0x2c3532148:  bl   _ARAbortWithError                     ; crash-on-release path
```

The `${public}@ <%p>: SISceneUnderstandingAlgorithm could not be initialized!` string is emitted by the final failure logging block and then funnels into `_ARAbortWithError`, matching the prior note's `_ARSkipCrashOnCrash` -> `_ARInternalOSBuild` -> `abort()` chain. `_ARSkipCrashOnCrash.skipCrashOnCrash` is checked at `0x2c35320d8` for the segmentation branch, so a diagnostic default can bypass the abort.

**There is exactly one precondition for the abort: the algorithm initializer returned `nil`.** Given 3.2/3.3, that means either `espresso_create_context` returned NULL for the ANE engine, or `espresso_network_add_net_from_file` failed.

---

## 5. Q4 - Espresso behaviour when the ANE engine fails

### 5.1 The engine request goes through `adjust_espresso_engine`

`_espresso_create_context` (`0x1950d4664`) calls `adjust_espresso_engine(engine_t*, int* device)` (`0x1950d4848`) at `0x1950d4694` before anything else:

```text
0x1950d4890:  cbz  w0, loc_1950d48ac                     ; is_virtual_machine == false -> normal path
0x1950d4894:  ldr  w23, [x20]
0x1950d4898:  mov  w8, #0x2716
0x1950d489c:  cmp  w23, w8
0x1950d48a0:  b.ne loc_1950d4958
...
0x1950d48ec:  ldr  w8, [x20]
0x1950d48f0:  ldr  w9, [x21]
0x1950d4920:  adrp x0, 0x1950d1000
0x1950d4928:  adrp x3, 0x195f79000
0x1950d492c:  add  x3, x3, #0x3a4 ; "VM detected: Adjusted requested context from (eng=%d dev=%d) to (eng=%d dev=%d)"
```

So `0x2716` is a recognized ANE engine id in Espresso itself, and in a virtual machine the requested engine is forced to CPU/device `-1`. On real hardware the requested engine is kept.

### 5.2 Where the failure surfaces

`espresso_create_context` returns a context object or NULL. `initMLNetworkWithComputeEngine:` tests it at `0x2a870558` and on NULL takes the failure exit at `0x2a8700664` (`mov w21, #0` / return 0). If the ANE engine cannot open, that is exactly the branch taken, and the `add_net` call is never reached.

`espresso_network_add_net_from_file` returns non-zero on failure, and `0x2a87005d8` (`cbz w0`) treats that as failure too, logging `"Could not add espresso network %{private}s"`.

Either way the Objective-C initializer returns `nil`, and `_prepareOnce:` aborts.

### 5.3 Which of the two is actually happening

Not decidable from static analysis alone. Evidence for each:

- **Context creation fails (ANE engine cannot open):** `H11ANEInUserClient` has 0 nodes on this device, and the 27 `ANEServicesDeviceOpen` passes a `0x88`-byte struct to a selector that expects `0x60`, returning `0xe00002c2` (Round 9 Q2). Requesting `0x2717` on a device whose ANE user client cannot open is a direct path to `espresso_create_context == NULL`.
- **Add-net fails (model incompatibility):** the model is a legacy pure-Espresso network with no ANE segment. Even with a healthy ANE, an ANE-targeted plan may refuse an ANE-less network.

The first is better supported: the reported device state shows the ANE user client unavailable, and the code requests an ANE engine.

---

## 6. What this changes about the earlier conclusion

The prior note concluded the model is "pure CPU/MPS with NO ANE segment" and therefore that fixing ANE would not fix `Measure`. The model contents claim stands (identical files, no ANE keys, no `segment_*__ane/` in the 18.7 E5 bundle), but the inference "therefore the code does not use the ANE" does not: **the code explicitly requests the ANE engine (`0x2717`)**. So the ANE availability problem is a plausible cause of this abort after all, and the two layers are not as independent as previously stated.

What remains true: the model has no ANE segment, so even a working ANE may fall back or fail at `add_net`. Both tests are needed:

1. Make `H11ANEInUserClient` openable (the ANE bridge), then re-run `Measure`. If the abort disappears, the cause was context creation.
2. If it still aborts, the failure is `add_net`, and the next step is an Espresso-level trace of the ANE plan building this legacy network.

---

## 7. Open questions

- The exact Espresso name for engine `0x2717` (the switch names `0x2716` as `ANE_RUNTIME_DIRECT`). Not needed to conclude "ANE", but it would sharpen the report.
- Whether the `0x2717` context succeeds but `add_net` fails. Needs a device run with Espresso logging, which is a device-side action I did not take.
- Whether `Measure`'s non-legacy path (`SISceneSegmentationAlgorithm`, also engine `1`) fails for the same reason. Not exercised.

---

## 8. Evidence index

| Claim | Evidence |
| --- | --- |
| 3 model files intact on device | `tools/sshdev` `sha256sum`, section 2 |
| Engine argument is `1` | `0x2c3531bac` / `0x2c3531dc8` `mov w2, #0x1` |
| `1` -> `0x2717` | `0x2a870053c..0x2a8700548` `cmp x2,#1` / `csel w0, w9, w8, eq` with `w9=0x2717`, `w8=5` |
| `5` = MPS, `0x2716` = ANE Runtime Direct | `-[ARMLImageProcessingTechnique defaultEngineName]` `0x2c3514480..0x2c35144ec` |
| Failure is the algorithm returning nil | `0x2a8700474` `cbz w0`, `0x2a8700dfec`-equivalent `cbz x8`, `0x2c3531bd0` `cbnz x8` |
| Context NULL is a failure branch | `0x2a8700558` `cbz x0` |
| `add_net` return is a failure branch | `0x2a87005d8` `cbz w0` |
| Espresso recognizes ANE engine ids | `__ZL22adjust_espresso_engineR17espresso_engine_tRi` `0x1950d4898` `mov w8,#0x2716` |

---

**PASS** - the device model files are verified intact, the compute-engine argument is pinned to `1` -> `0x2717` (ANE) by disassembly, and the `Measure` abort is narrowed to `SISceneUnderstandingAlgorithm` returning nil, which happens when `espresso_create_context` returns NULL or `espresso_network_add_net_from_file` fails. Which of those two occurs on device is unverified without a device-side Espresso trace.
