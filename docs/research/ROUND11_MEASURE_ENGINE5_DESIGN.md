# Round 11 - `Measure` engine-5 fallback: capability probe, marker gate, and exact hook sites

- **Date:** 2026-12-22
- **Agent:** `r11-measure-engine5-design` (research slice, read-only)
- **Repo HEAD:** current working tree (no source edited)
- **Device class:** iPhone XS Max (`D331p`, A12 / `h11`), `24B156` (iOS 27.2.1) userland on `22H390` (iOS 18.7.12) kernel/SEP.
- **Method:** host-only static analysis. Sources read: `24B156` DSC images `SceneIntelligence`, `ARKitCore`, `Espresso` (extracted read-only with `ipsw dyld extract --slide`), `Measure.app/Measure` from the `24B156` rootfs mount `/private/tmp/l9/os24`, the `SceneSegmentationLegacy.mlmodelc` JSON, and the Liter8 sources `device/hybrid27fix/l8hybrid27.c`, `device/launchdhook/lhook.c`, `device/sshrd_provision.sh`, `device/fetch_payloads.sh`, `scripts/device_hybrid_provision.py`.
- **No device writes, no repo source changes.** The only file written is this report.

## Evidence classes

| Tag | Meaning |
| --- | --- |
| **[S]** | Instruction, ivar, table entry or string read directly from the cited binary address |
| **[L]** | Read from an on-disk firmware tree (model JSON, plist, app binary) |
| **[I]** | Inference from [S]/[L], not itself observed |
| **unverified** | Cannot be decided from static analysis; needs a device run |

Prior rounds are referenced as `ROUND9_DEEP_MEASURE_LEGACY.md`, `ROUND9_MEASURE_ARKIT_ANE.md`, `ROUND10_MEASURE_ARKIT_ANE.md`.

---

## 1. Corrections to the priors this round re-derived

| Prior claim | Re-derived this round | Evidence |
| --- | --- | --- |
| R9 §1.2: "the compute engine requested is `5` = MPS, not ANE"; R9 §6: "the code explicitly requests the ANE engine" | `SISceneUnderstanding initMLNetworkWithComputeEngine:` maps `x2 == 1 -> 0x2717`, else `5`. `eq` selects `w9 = 0x2717`. The caller passes `1`, so **ANE is requested**. R9 §1.2 is wrong, R9 §6 and R10 §3.1 are right. | [S] `0x2a870053c..0x2a8700548` |
| R9 §1.4: "the failing call is `add_net`, not `create_context`, because the context is non-NULL" | Not established. `espresso_create_context(0x2717, -1)` returns non-NULL only if `supports_platform(0x2717)` is true, and on this device `aned` reports `ANE device not open` with zero `H11ANEInUserClient` nodes (R10 §4). Which branch fails is **unverified**. | [S] + [I] |
| R10 §5.2: the fix is a retry of the ANE context onto engine `5` | **Insufficient on its own.** ARKit aborts whenever the algorithm object is `nil`, and it re-passes engine `1` on every retry. See section 4. | [S] |
| R8 §2.2b: "`SceneIntelligence` has the string `ANE is not available on this device. Initializing by MPS instead`" | True, but that string is in `-[SIModel initWithNetworkConfiguration:]` (`0x2a87278b0`), which decides between the `h11`/`h12` E5 model directories. It does **not** touch the engine number, and `SISceneUnderstanding` does not use `SIModel`. | [S] `0x2a87278bc..0x2a87278cc` |

---

## 2. Q1 - exact engine-selection sites

### 2.1 `-[SISceneUnderstanding initMLNetworkWithComputeEngine:]` `0x2a870050c`

```text
2a870053c:  cmp   x2, #0x1
2a8700540:  mov   w8, #0x5            ; MPS
2a8700544:  mov   w9, #0x2717         ; ANE
2a8700548:  csel  w0, w9, w8, eq      ; x2==1 -> 0x2717 else 5
2a870054c:  mov   w1, #-1             ; device default
2a8700550:  bl    espresso_create_context
2a8700554:  str   x0, [x21, #0x8]     ; _context  (OBJC_IVAR_$_SISceneUnderstanding._context)
2a8700558:  cbz   x0, 0x2a8700664     ; NULL -> mov w21,#0 ; return 0
...
2a87005d4:  bl    espresso_network_add_net_from_file
2a87005d8:  cbz   w0, 0x2a87006e8     ; 0 -> continue
```

- **No retry.** The engine is computed once from `x2`; on `NULL` context the method returns `0` immediately ([S]).
- On the `add_net` failure path, `0x2a87006e8` starts a second stage (`espresso_plan` queries, `espresso_network_bind_*`), which returns 0 on its own failures. Both failure paths end in `mov w21,#0`.
- Signature: `- (BOOL)initMLNetworkWithComputeEngine:(unsigned long long)engine` - `x2` is the engine, `w0` is the BOOL result.
- Callers: exactly one, `-[SISceneUnderstanding initWithComputeEngine:]` `0x2a8700470`, which tests `cbz w0` at `0x2a8700474` and returns `nil`. That is called only from `-[SISceneUnderstandingAlgorithm initWithInputResolution:andComputeEngine:]` `0x2a870dfd8`, which stores the result at `[x19,#0x8]` and tests `cbz x8` at `0x2a870dfec` ([S]).

### 2.2 `-[SIBaseNetworkEspresso initContext]` `0x2a8714474`

```text
2a871448c:  ldr   x8, [x0, #0xd8]     ; _engineType
2a8714490:  cmp   x8, #0x0
2a8714494:  mov   w9, #0x5
2a8714498:  csel  w9, w9, wzr, eq     ; 0 -> 5, else 0
2a871449c:  cmp   x8, #0x1
2a87144a0:  mov   w8, #0x2717
2a87144a4:  csel  w0, w8, w9, eq      ; 1 -> 0x2717
2a87144ac:  bl    espresso_create_context
2a87144b4:  str   x0, [x20, #0xc8]    ; _context
2a87144dc:  cmp   x19, #0x0
2a87144e0:  cset  w0, ne            ; returns YES/NO, never retries
```

- Ivar offset is `0xd8` (`_engineType`, `OBJC_IVAR_$_SIBaseNetworkEspresso._engineType`), and the accessor is `-[SIBaseNetworkEspresso engineType]` `0x2a871692c` = `ldr x0,[x0,#0xd8]` ([S]). Values are not limited to `{0,1}`: `2` maps to engine `0` (CPU), anything else non-`1` maps to `5`.
- `SIBaseNetworkEspresso` is a base class. Subclasses found in this binary: `SIVisualLogger` is unrelated; the E5RT path is the separate `SIBaseNetworkE5RT` family (`_aneService` ivar). No subclass overrides `initContext` in this image ([S] via `__OBJC_$_INSTANCE_METHODS_SIBaseNetworkEspresso`).

### 2.3 Other `0x2717` / `0x2716` immediates in the `Measure` call chain

Searched the full `__text` of `SceneIntelligence`, `ARKitCore` and `Measure` for `mov wN,#0x271x`:

| Image | Site | Meaning |
| --- | --- | --- |
| `SceneIntelligence` | `0x2a8700544`, `0x2a87144a0` | the two above |
| `ARKitCore` | `0x2c35143e0` `-[ARMLImageProcessingTechnique defaultEngine]` -> `mov w0,#0x2717` | the per-technique default engine |
| `ARKitCore` | `0x2c35144b8` | name switch, `ESPRESSO_ENGINE_ANE_RUNTIME_DIRECT` naming |
| `ARKitCore` | `0x2c35df790` `-[ARCubemapCompletion init]` -> `espresso_create_context(0x2717, -1)`, `cbz x0` at `0x2c35df7a4` | a second ANE-context consumer |
| `ARKitCore` | `0x2c3531510` `mov w0,#0x271c` | out of range for this path |
| `Measure` | none in `0x2716..0x271b` (only `0x2710/0x2711/0x2719` constant-folds) | - |

`Espresso.hardware::supports_platform` `0x1950d4af0` is the only place that decides ANE availability for `0x2717`, and it caches `has_ane` in `__DATA_DIRTY,__bss __ZZN8Espresso8hardware17supports_platformENS_8platformEE7has_ane` (`0x1ee0e4048`), behind `once_token` `0x1ee0e4058` ([S]). The ANE answer is a plain byte read.

---

## 3. Q3 - the capability probe, and why the marker alone is not enough

The probe must answer "is the ANE actually usable by this process on this kernel", not "is this an A12" and not "does a file exist".

Recommended probe, cheapest first:

1. `IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching("H11ANEIn"))` - the service exists even when unusable (R10 §4 shows `FirmwareLoaded=Yes`, `DevicePowerState=0`).
2. Open the user client and call `ANE_DeviceOpen` (`sel 0`, `0x88` struct) with the 27 `ANEServices` ABI. This is exactly the call that fails with `0xe00002c2` against the 18.7 kext (R9 §2.2, R10 §2.1). A failure here is the definitive "ANE unusable" answer, and it is the same check `aned` performs.
3. Fallback if (2) is undesirable inside an injected process: read `Espresso::hardware::supports_platform(0x2717)` once and cache it. It is an existing, already-consulted boolean, not a new heuristic.

Do **not** gate on `hw.machine`, `ProductType`, or an OS version string: the same board must stay stock when the ANE works, and the whole point is that capability, not identity, decides.

The `l8hybrid27` marker (`<jbroot>/.liter8-hybrid27`, root-owned regular file, no group/other write) already gates injection and is verified with `lstat` + ownership checks (`l8hybrid27_trusted_marker_file` `device/hybrid27fix/l8hybrid27.c:583`). It is a *user-opt-in* gate. The ANE probe is the *correctness* gate. Both are required:

- marker absent -> hook never runs, zero effect (stock behavior on every boot).
- marker present, ANE probe true (real A13) -> hook returns the stock answer unchanged.
- marker present, ANE probe false (this A12 hybrid) -> engine-5 substitution.

---

## 4. Q2 - why a retry inside `SceneIntelligence` cannot fix `Measure`

The abort chain in `-[ARSISemanticSegmentationTechnique _prepareOnce:]` `0x2c3531b54` (ARKitCore):

- `0x2c3531bac` / `0x2c3531dc8` pass `w2 = #1` to the algorithm initializers.
- After each creation, `cbnz x8` jumps to success (`0x2c3531bd0`, `0x2c3531de0`).
- On `nil`, ARKit logs `"... SISceneUnderstandingAlgorithm could not be initialized!"` and retries **with the same engine `1`** (`0x2c3531eb8`, `0x2c3531fc4` are `mov w2,#1`).
- When all retries fail: `_ARInternalOSBuild` `0x2c353854c`; if it returns 0, `0x2c35321a0` calls a function that does not return (`arabort`/`abort`). `_ARAbortWithError` `0x2c3643378` ends in a `5-arg` abort-style call with `w0=0x2b`.

Consequences:

- A hook that only retries the *context* inside `SISceneUnderstanding` would hide the first failure, but if the MPS plan then fails at `add_net`, the algorithm is still `nil` and ARKit still aborts. That only moves the failure.
- Therefore the substitution must happen at the **engine argument** seen by `SISceneUnderstanding` (and by `SIBaseNetworkEspresso`), so that the whole method - context, plan, `add_net`, bindings - is built as an MPS plan from the start.
- ARKit's own `0x2717` sites (`defaultEngine`, `ARCubemapCompletion init`) are separate techniques. If `Measure` later aborts there, the same hook has to cover them; for now the abort is in the semantic-segmentation technique, so scope to `SceneIntelligence` first.

---

## 5. Q2 - where the hook goes, and its shape

### 5.1 Decision: a dedicated scoped `TweakInject` filter, not a new `l8hybrid27` section

| | `l8hybrid27` (existing dylib) | Dedicated `l8measure` tweak (recommended) |
| --- | --- | --- |
| Injection | every spawn while the marker is armed (lhook inserts `kHybrid27` globally, `lhook.c:1127`) | ElleKit filter: exactly `Measure` (executable) |
| Blast radius | all 27 userland processes get a new Objective-C swizzle | one app; a crash cannot touch boot, daemons, or SSH |
| Style constraint | documented "zero Objective-C / Foundation linkage", PPL-safe pure C interpose (`l8hybrid27.c:1..14`) | Objective-C is allowed and needed for `method_exchangeImplementations` |
| Build/verify | `build.sh` asserts exactly `5` interposers and "unexpectedly links ObjC/CF/private frameworks" fails | new `build.sh`, new plist, new provision entry |
| Failure mode | a bug reaches PID 1-adjacent processes | a bug reaches `Measure` only, which is not boot critical |

`l8hybrid27`'s whole design is "pure C, no Objective-C, interpose only". Adding an ObjC runtime swizzle there contradicts its own verification (`device/hybrid27fix/build.sh` lines asserting no ObjC linkage). A dedicated tweak is the smaller change and the safer one.

`Measure` is not in `kHardDeny`, `kSetuidDeny`, `kDefaultDeny` or `etc/lhook.deny` (`device/launchdhook/lhook.c:144..168`, `lhook.deny`), so injection into it is allowed today. It is also not in `kHybrid27BootCritical` (`lhook.c:801`), which is correct: it is not boot critical.

### 5.2 Exact hook

```text
Target 1: -[SISceneUnderstanding initMLNetworkWithComputeEngine:]   (BOOL, x2 = engine)
Target 2: -[SIBaseNetworkEspresso initContext]                       (BOOL, x0->_engineType at +0xd8)
```

Shape (one file, ~90 lines, ObjC):

1. `+load` or a constructor: `if (!marker_ok()) return;` then `if (!ane_probe()) g_force_engine5 = 1;`.
2. `marker_ok()`: reuse `l8_jbroot` + the same `lstat` trust checks as `l8hybrid27_trusted_marker_file`, on the same `<jbroot>/.liter8-hybrid27` file. Do not invent a second marker: one file already means "this is a hybrid boot".
3. `ane_probe()`: section 3, cached in a `dispatch_once`.
4. `method_exchangeImplementations` on the two selectors, only after both gates pass.
5. Swizzled `initMLNetworkWithComputeEngine:`: if `engine == 0x2717` and `g_force_engine5`, call the original with `5`; else forward unchanged.
6. Swizzled `initContext`: if `[self engineType] == 0x2717` and `g_force_engine5`, temporarily store `5` in the `0xd8` ivar via `object_setIvar`-free direct `*(uint64_t *)((char *)self + 0xd8)` (offset is [S]), call original, restore when it fails; else forward unchanged.

### 5.3 Required pass-through cases

| Case | Expected |
| --- | --- |
| feature disabled / marker absent | hooks never installed; stock |
| ANE works (real A13) | probe true; hooks never installed; stock |
| non-`Measure` process | filter does not inject |
| `SceneIntelligence` missing / class nil | `NSClassFromString` returns nil, no swizzle, no crash |
| `initContext` for engine `0`, `2` or other | unchanged (`0 -> 5`, `2 -> 0`, other -> `5` is stock) |
| ANE probe throws / times out | treat as "ANE usable" (fail open to stock), never force engine 5 |

---

## 6. Q3 - does the legacy model run on engine 5?

- `SceneSegmentationLegacy.mlmodelc/model.espresso.net` is a 90-layer plain Espresso graph: `convolution` 59, `upsample` 15, `elementwise` 10, `pool` 3, `concat` 1, `reduce` 1, `softmax` 1 [L]. No ANE-specific keys, no `segment_*__ane`.
- MPS is present in 27 `Espresso` (supports_platform returns 1 for the MPS platform through the Metal check at `0x1950d4b2c..0x1950d4b44`) [S].
- Whether every one of these 90 ops lowers on the MPS backend, and whether the plan then accepts the network, is **unverified**. All seven op types are ordinary MPS-supported primitives, so the expectation is positive but it must be measured.
- CPU (`0`) is the guaranteed fallback if MPS is rejected: `SIBaseNetworkEspresso` maps engine `2` to `0`, and `pre_validate_context` never blocks engine `0`.

---

## 7. Q4 - provisioning wiring and tests

Current wiring (all read this round):

| File | Role |
| --- | --- |
| `device/fetch_payloads.sh:1066..1108` | builds every `TweakInject` tweak, lints its plist, checks its install name, stages dylib+plist |
| `device/sshrd_provision.sh:1762..1790` | `TWEAK_SET` table `src:dst:mode:pkg`, one line per file |
| `device/sshrd_provision.sh:1746..1750` | step comment: installing changes nothing until `lhookctl enable` |
| `device/sshrd_hybrid_transplant.sh:811` | `l8hybrid27.dylib` -> `/mnt1/usr/lib/l8hybrid27.dylib` |
| `device/sshrd_hybrid_transplant.sh:1200` | `JB_HYBRID_MARKER='${DATA_JBROOT}/.liter8-hybrid27'` armed by the transplant |

Fresh-install additions needed: one `build.sh` + `.c` + `.plist` under `device/measurefix/`, one build+copy block in `fetch_payloads.sh`, two `TWEAK_SET` lines (rootless and roothide tables). No change to the marker: the transplant already arms it.

Tests:

- Host unit test (`LITER8_MEASURE_TEST` compile, same pattern as `l8hybrid27.c`): marker untrusted (world-writable / symlink / directory) -> no swizzle; probe false + marker ok -> engine `0x2717` becomes `5` and every other value unchanged; probe true -> zero substitution; double install idempotent; `initContext` restores `0xd8` on failure.
- `plutil -lint` on the filter plist, and an install-name check in `fetch_payloads.sh` like the other tweaks.
- Device (operator-approved only): `Measure` launches without the `SISceneUnderstandingAlgorithm could not be initialized` abort, and `oslog` shows an MPS plan. Negative: remove the marker and the abort returns unchanged.

---

## 8. Not verified

- Whether `espresso_network_add_net_from_file` accepts the 90-layer legacy network on an MPS plan.
- Whether `Measure` aborts in `ARCubemapCompletion init` after the segmentation fix.
- Whether the ANE probe inside a sandboxed `Measure` process can open `H11ANEInUserClient` at all (entitlement `com.apple.ane.iokit-user-access`). If it cannot, the probe must fall back to `supports_platform(0x2717)`.
- The exact reason `espresso_create_context(0x2717,-1)` fails on this device (no `.ips` were available; R10 §4 confirms only the downstream `aned` error).

---

## Verdict

**PASS (design)** - the two engine sites, their ivars and callers are pinned by disassembly; the ANE request is `0x2717` and there is no retry anywhere in the chain; ARKit aborts on `nil` with no engine-5 path, so the substitution must be at the engine argument; and a marker+capability gated, `Measure`-scoped ElleKit tweak is the smallest change that leaves a fully working ANE device byte-for-byte stock. Model accuracy on MPS remains to be measured.
