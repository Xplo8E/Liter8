# Round 12: `Measure` engine-5 crash and `SpringBoard` / `audiomxd` CMWakeGesture abort

- **Date:** 2026-12-23
- **Agent:** `r12-measure-cmwake` (research slice, read-only)
- **Device class:** iPhone XS Max (`iPhone11,6`, `d331pap`, A12 / `h11`), `24B156` iOS 27.2.1 userland on `22H390` IOS 18.7.12 kernel/SEP.
- **Repo HEAD:** `fa64ed6` (Round 11 payloads deployed; deployed `l8measure.dylib` and `l8roothidehooks.dylib` SHA-256 equal repo HEAD).
- **No repo source edits, no device writes, no daemon restarts, no reboot.** The only repo file written is this report.

Evidence tags: **[HW]** live/host-measured device state, logs, hashes or copied images; **[LOG]** crash report or persisted log text; **[STATIC]** binary disassembly or source reading; **[INFER]** reasoned from the above; **unverified** means not directly measured this round.

## Verdict

| # | Finding | Severity | State |
| --- | --- | --- | --- |
| 1 | `Measure` abort is `-[ARSISemanticSegmentationTechnique _prepareOnce:]` reaching its release-build `abort()` at ARKitCore `0x2c35321a0` after every `SISceneUnderstandingAlgorithm` initialization with engine `1` returns `nil`; the preceding message is `ARCrash: SISceneUnderstandingAlgorithm could not be initialized!` | High | root-caused |
| 1a | `l8measure` was loaded and its marker was armed, but its hook never installed: the capability probe `Espresso::hardware::supports_platform(0x2717)` returns true on any A12 because `has_ane` is `MGGetBoolAnswer("HasAppleNeuralEngine")`, not an ANE-open test. The Round 11 engine-5 substitution therefore never ran. | High | root-caused |
| 1b | Whether engine-5 substitution alone makes `espresso_network_add_net_from_file` / the 90-layer legacy MPS plan succeed | Medium | unverified |
| 2 | `SpringBoard` and `audiomxd` abort at `CoreMotion +0xc1b9c` `__assert_rtn(..., "CMWakeGesturePhone.mm", 0x24f, "false")` inside `+[CMWakeGestureManager toPropertyC:]` because `w2 = GestureReport[0x10]` (`startState`) is `>= 12`. | High / boot | root-caused (assert + argument source); exact producer value 12 **deduced**, not read live |
| 2a | The Round 11 fix is in `l8roothidehooks`, an ElleKit `TweakInject` dylib. Neither crashing process loads it: the `SpringBoard` that crashes is the pre-session `pid 36` that `l8boot` later kills/restarts after enabling injection; `audiomxd` is excluded from the filter and from `l8boot`'s restart list. Both hold only the early `l8hybrid27.dylib` insertion. | High / boot | root-caused |
| 2b | Which exact 22H390 AOP/AppleSPU producer step yields a state byte `>= 12` (a real `Sleep` value vs a field/layout mismatch) | Medium | unverified |

---

## Bug 1 — `Measure` abort in `_prepareOnce:`

### Symptom

`/tmp/r12logs/Measure-2026-12-22-165346.ips` (`com.apple.measure`, pid `4388`, `procLaunch 16:53:43.93`, capture `16:53:45.47`, boot uptime `470` s) is `EXC_CRASH` / `SIGABRT` (`abort() called`). Faulting thread queue `com.apple.arkit.technique.prepare` [LOG]:

```text
3  ARKitCore  +0x8a1a4  -[ARSISemanticSegmentationTechnique _prepareOnce:]  symbolLocation 1616
4  ARKitCore  +0x6e724  -[ARMLImageProcessingTechnique prepare:]
5  ARKitCore  +0x755b8  -[ARParentTechnique prepare:]
...
9  ARKitCore  +0xc9064  __53-[ARSession _updateSessionWithConfiguration:options:]_block_invoke
```

Loaded images include `/usr/lib/lhook`, `/usr/lib/l8hybrid27.dylib`, and `<jbroot>/usr/lib/TweakInject/l8measure.dylib` (UUID `0780f8a9-...`). The deployed `l8measure.dylib` hashes equal `device/measurefix/l8measure.dylib` at HEAD (`8c17640e...`) and `<jbroot>/.liter8-hybrid27` is a root-owned `0644` regular file [HW].

### Exact abort site in `24B156` `ARKitCore`

Extracted `ARKitCore` UUID `84967321-...` (matches the crash report) from the `24B156` DSC; image base `0x2c34a8000`; crash address `base + 0x8a1a4 = 0x2c35321a4`. `_prepareOnce:` starts at `0x2c3531b54`; `0x2c35321a4 = _prepareOnce + 0x650` (report `symbolLocation` 1616 = 0x650) [STATIC]:

```text
2c3531b88  cmp w8, #1                     ; _isLegacyModel == 1?
2c3531b8c  b.ne 0x2c3531c5c               ; non-legacy branch

; legacy path:
2c3531b90..1b98  objc_alloc(SISceneUnderstandingAlgorithm)
2c3531ba0..1bac  x0=self; networkInputScaleBeforeRotation; w2 = #1
2c3531bb0  bl initWithInputResolution:andComputeEngine:  ; engine 1
2c3531bd0  cbnz x8, success_return
...
2c3531e50  adrp/add "…SISceneUnderstandingAlgorithm could not be initialized!"
2c3531e5c  … log helper, then retries at 2c3531dac with w2 = #1 again

2c3531ff4..2014  build NSString "SISceneUnderstandingAlgorithm could not be initialized!"
2c3532018..202c  build NSString "ARCrash: %@"
2c353204c  bl _ARInternalOSBuild
2c3532050  cbz w0, 0x2c35321a0              ; release build: w0 == 0 -> abort
2c3532054..2058  mov x0,x20; bl _ARAbortWithError   ; non-release branch
...
2c35321a0  bl 0x2c80d07f0                    ; abort stub; return addr 0x2c35321a4
```

The same convergence exists on the non-legacy branch at `0x2c3532140`: `cbz w0, 0x2c35321a0` after `_ARInternalOSBuild`, with the `SISceneSegmentationAlgorithm` message at `0x2c35320f0..0x2c3532138`. The crashing frame is `abort()` called from `_prepareOnce+0x650` (`0x2c35321a4`) [STATIC].

`initLegacyAlgorithmUsingSynchronizedUltrawide:` (`0x2c353186c`) sets `_isLegacyModel = 1` and logs `"Running scene segmentation technique legacy by SceneIntelligence"`; `initUsingSynchronizedUltrawide:` (`0x2c3531a04`) sets it to 0 [STATIC]. Measure's semantic-segmentation path is the legacy `SceneSegmentationLegacy.mlmodelc` path established by Rounds 9/10 ([STATIC] `SISceneUnderstanding` loads `SceneSegmentationLegacy.mlmodelc`; R10 §1). Therefore the abort path is the legacy `SISceneUnderstandingAlgorithm` retry exhaustion, and the immediate precondition is **every engine-1 `SISceneUnderstandingAlgorithm` init returning nil** (the `ARCrash` string is assembled before the abort).

### Why `l8measure`'s hook did not run

Source `device/measurefix/l8measure.m`:

- `l8measure_install_once()` (`:342`) returns without installing anything when the marker check fails or when `l8measure_probe_ane()` returns `L8AneProbeUsable` (`:347`). Only `Unusable` enables substitution and attempts the swizzles; only `Unknown` logs "inconclusive…".
- The probe (`:150`) is just `dlsym(RTLD_DEFAULT, "__ZN8Espresso8hardware17supports_platformENS_8platformE")(0x2717)`.
- `24B156` `Espresso::hardware::supports_platform` at `0x1950d4af0` [STATIC]:
  - `cmp w8, w0, lsr #1` with `w8=0x138b` matches `0x2717` (`0x2717>>1 = 0x138b`).
  - It reads cached byte `__ZZN8Espresso8hardware17supports_platformENS_8platformEE7has_ane`; on a non-VM device (`is_virtual_machine()==0`) it returns that byte directly (`loc_1950d4c2c: w19=1`).
  - The once-block `___ZN8Espresso8hardware17supports_platformENS_8platformE_block_invoke` (`0x1950d4d08`) sets `has_ane = [ANEDeviceInfo hasANE]`.
  - `+[_ANEDeviceInfo hasANE]` (`0x1bdedc578`) for non-VM falls into a once block (`0x1bdedcee4`) that calls `MGGetBoolAnswer("HasAppleNeuralEngine")` and caches the result in `__ZZ24+[_ANEDeviceInfo hasANE]E6hasANE` [STATIC].
- `HasAppleNeuralEngine` is a static hardware Gestalt capability, true on A12 (iPhone11,6, `D331pAP`, `t8020` in MobileGestalt cache) [HW]/[INFER]. It does **not** test whether the 24B156 ANE stack can drive the 22H390 `AppleH11ANEInterface` kext (R10 measured `aned` "ANE device not open" and zero `H11ANEInUserClient` nodes).

Consequently `l8measure_probe_ane()` returns `L8AneProbeUsable`; `l8measure_install_once()` returns silently before swizzling `-[SISceneUnderstanding initMLNetworkWithComputeEngine:]` or `-[SIBaseNetworkEspresso initContext]`.

This is confirmed by persisted log evidence and the dylib state [HW]/[LOG]:
- Persisted trace chunk `000000000000014a.tracev3` covers `16:50–17:08` (including the `16:53:44` Measure launch). Comparing raw 16-byte UUIDs: `Measure` process image UUID `41F8B262…` occurs 3 times; `l8measure` image UUID `0780F8A9-659E-39BB-BE3E-AAB81CC1DE43` occurs **0** times. A default/info `os_log` from `l8measure` would carry its format-string UUID; none exists. Its `try_hook_classes` success log ("`l8measure: engine5 substitution active`") and install log were never emitted.
- The l8measure uuidtext file `<device uuidtext>/07/80F8A9659E39BBBE3EAAB81CC1DE43` has mtime `Dec 22 16:53`, the launch moment (created by logd when the image logged or loaded), so the image was resident; only the substitution hook was absent.

### Root cause

`_prepareOnce:` aborts because the legacy `SISceneUnderstandingAlgorithm` initialization with engine `1` returns nil on every retry. On this hybrid device the 24B156 ANE/Espresso path cannot complete against the 22H390 ANE kext (R10), but `l8measure`'s capability gate asks `Espresso::supports_platform(0x2717)` whether the **hardware** has an ANE, not whether the 24B156 host stack can open/use it. `has_ane` is `MGGetBoolAnswer("HasAppleNeuralEngine")` = true on A12. The swizzles are never installed, so the engine-5 fallback is dead code on this device.

### Proposed fix (smallest correct change)

**File/function:** `device/measurefix/l8measure.m` — `l8measure_probe_ane()` (`:150`) and `l8measure_install_once()` (`:342`).

Replace the `supports_platform(0x2717)` capability gate with a **failure-observed substitution** at the existing `SISceneUnderstanding` hook, rather than a hardware predicate:

1. When the marker is armed, always install the exact selector/encoding-checked swizzle on `-[SISceneUnderstanding initMLNetworkWithComputeEngine:]` (and keep the `SIBaseNetworkEspresso initContext` swizzle as defense). Do not return early on `supports_platform == true`.
2. In `l8_initMLNetwork`, `static atomic_bool gAneInitFailed`:
   - If `engine != 1` or `gAneInitFailed` is false: call `orig(self, _cmd, engine)`. If it returns `NO` and `engine == 1`, set `gAneInitFailed = true` (do not retry on the same partially initialized object) and return `NO`.
   - On the next invocation (ARKit's existing retry in `_prepareOnce`, which allocates a fresh `SISceneUnderstandingAlgorithm` and calls `initWithInputResolution:andComputeEngine:1` again at `0x2c3531dcc` / later retry sites), `gAneInitFailed` is true → call `orig(self, _cmd, 5)` and return its result. Log `(raw engine, substitution, result)` once.
   - If the first engine-1 call succeeds (healthy A13, marker armed), nothing changes; engine 5 is never used.
3. Delete the `supports_platform`-based `l8measure_substituting()` gate (or keep it only as a never-trust-true prerequisite). Keep the marker `lstat` trust check and the class/selector/arity/encoding checks exactly as they are.

Why this is semantic, not a fixed offset: it uses the real Objective-C class/selector lookup and the real init return value in the same process/run as the failing call. It does not assume whether the failure is in `espresso_create_context`, `espresso_network_add_net_from_file`, or plan binding, and it does not depend on a hardware Gestalt flag. The only "offset" is the runtime `class_getInstanceVariable` lookup by name in the existing swizzle B.

**Regression risk:** For non-legacy paths and `SIBaseNetworkEspresso` callers, changing the engine ivar from 1 to 5 when `gAneInitFailed` is set only after a real engine-1 `SISceneUnderstanding` init failure; on a working ANE device the flag stays false. Marker absent or untrusted → no swizzles (stock). If the first engine-1 init fails for a transient reason, a healthy A13 could see a retry on MPS; only while the root-owned marker is armed. If MPS rejects the legacy 90-layer network, Measure still aborts (same visible failure, no worse); that is the unverified risk below.

**Tests:** extend `device/measurefix/test_l8measure.m`:
- marker absent/untrusted: hooks not installed;
- marker armed + first engine-1 `initMLNetwork` returns `NO`, second call receives engine `5` and returns `YES`;
- marker armed + first engine-1 returns `YES`: engine `5` is never called;
- engine other than 1 is passed through unchanged;
- `initContext` restores the ivar when `orig` fails.

### Smallest discriminating on-device test

Not run (read-only slice). On a future reboot with payload redeploy:
1. Launch Measure with `<jbroot>/.liter8-hybrid27` armed (operator action). Positive: Measure opens the measuring UI without the `ARKitCore` `SIGABRT`; the unified log contains the new `l8measure` substitution/fallback line and no `"SISceneUnderstandingAlgorithm could not be initialized"` `ARCrash`.
2. Negative control: remove/rename the marker, relaunch Measure; it must abort at the same `_prepareOnce+0x650` address. This separates the marker-gated fallback from an unrelated change.
3. If Measure still aborts at the same address with the fallback active, capture the new log line's `(engine 5 result)`; that proves the MPS plan/`add_net` failed and moves the next fix into the legacy network/E5 engine lowering, not the gate.

---

## Bug 2 — `SpringBoard` and `audiomxd` `CMWakeGesturePhone` assert

### Symptom and exact assert

Both crash reports (`SpringBoard-2026-12-22-164730.ips`, pid `36`, capture `16:47:19`; `audiomxd-2026-12-22-164956.ips`, pid `147`, capture `16:49:55`) are `EXC_CRASH` / `SIGABRT`, faulting queue `com.apple.CoreMotion.CMWakeGesturePhonePrivateQueue`, identical stack [LOG]:

```text
libsystem_kernel.dylib +0xb1fc  __pthread_kill
libsystem_pthread     +0x7440  pthread_kill
libsystem_c           +0x7996c abort
libsystem_c           +0x78de0 __assert_rtn
CoreMotion            +0xc1b9c   <-- return address inside +[CMWakeGestureManager toPropertyC:]
CoreMotion            +0x3a210   <-- return address in onWakeUpdated: block -> toPropertyC:
```

`24B156` `CoreMotion` (`base 0x1b49ea000`, static base `0x1a8746000`, slide `0xc2a4000`; UUID `f6dfd6eb-...`) [STATIC]:

```text
toPropertyC::
0x1a8807b60  cmp w2, #0xc
0x1a8807b64  b.hs 0x1a8807b70                 ; assert branch
0x1a8807b68  mov w0, w2
0x1a8807b6c  retab                            ; accepts state < 12, returns it
0x1a8807b70  pacibsp
0x1a8807b7c..80  adrp/add x0, "+[CMWakeGestureManager toPropertyC:]"
0x1a8807b84..88  adrp/add x1, "CMWakeGesturePhone.mm"
0x1a8807b8c..90  adrp/add x3, "false"
0x1a8807b94  mov w2, #0x24f                   ; line 591
0x1a8807b98  bl ___assert_rtn_stub
0x1a8807b9c  crash return address (CoreMotion +0xc1b9c)
```

Assert message is `__assert_rtn` with expression **`"false"`**, file `CMWakeGesturePhone.mm`, line `0x24f` (591), function `+[CMWakeGestureManager toPropertyC:]`; the guard is `state < 12` [STATIC].

### Where the offending value comes from

The only caller is `sub_1a877fc78` (`CoreMotion +0x3a210` is its return address; `-[CMWakeGestureManager onWakeUpdated:]_block_invoke`) [STATIC]:

```text
0x1a877fd44  ldrb w2,  [x8, #0x9]    ; report.notification
0x1a877fd48  ldrb w24, [x8, #0xa]    ; mode
0x1a877fd4c  ldrb w28, [x8, #0xb]    ; startPose
0x1a877fd50  ldrb w22, [x8, #0xc]    ; endPose
0x1a877fd54  ldrb w25, [x8, #0xd]    ; hostWakeReason
0x1a877fd58  ldrb w10, [x8, #0xe]    ; inferred
0x1a877fd5c  ldrb w11, [x8, #0xf]    ; suppression
0x1a877fd60  ldrb w9,  [x8, #0x10]   ; startState
0x1a877fd64  stp  w9, w11, [sp, #0x18]
0x1a877fd68  ldrb w8,  [x8, #0x11]   ; endState
0x1a877fd6c  stp  w8, w10, [sp, #0x24]
...
0x1a8780200  ldr x0, [x28]
0x1a8780204  bl  _objc_msgSend
0x1a8780208  ldr w2, [sp, #0x18]     ; startState -> w2
0x1a878020c  bl  0x1b00148d0         ; +[CMWakeGestureManager toPropertyC:]
```

So `w2` is the raw `GestureReport` payload byte at offset `0x10` (`startState`) from the CoreMotion wake-gesture event, passed unchanged to `+toPropertyC:`. Because the assert fired, the byte is `>= 12`. `24B156`'s enum has `CMWakeGestureStateSleep = 12` as the first state outside the 18.7-era 0..11 range; `12` is the most likely exact value (Round 11 deduced it from the enum and register state); `13..15` remain possible. The register dump in both Dec 22 reports matches Round 11 (`x10=2`, `x19=6`, `x26=2`) [LOG]; `x2` itself is clobbered by `__assert_rtn` and is `0` in the report, so the byte cannot be read back from the crash state [HW].

The byte is supplied through the `22H390` kernel `AppleSPU`/AOP wake-gesture HID path (the live `gesture` report descriptor is usage page `0x0cff`, usage `3`, 28-byte input report; Round 11 §4 measured it via `ioreg`), and consumed by the `24B156` `CoreMotion` image in each process. The producer is before any userland tweak runs. Whether the 22H390 producer emits a real `12` or the 24B156 consumer's field interpretation reads a different raw byte is **unverified** this round; both cases present the same raw byte to the same assert.

### Why the Round 11 fix cannot affect these processes

Round 11 (`8f9222c` + `3ea7bfe`) added the `12 -> 11`, `13..255 -> 0` mapping behind `l8_rh_hybrid27_marker_armed()` in `device/roothidehooks/l8roothidehooks.m:404` (`l8_cm_wake_sanitize_state`, `l8_sb_cm_toPropertyC`, `l8_sb_cm_toState` installed in `l8_rh_install_springboard_hooks` at `:1299`). That code is correct as far as it goes, but it never runs in either crashing image:

1. **Injection is an ElleKit `TweakInject` dylib.** `device/roothidehooks/l8roothidehooks.plist` filters `Executables: SpringBoard, lsd` only. It is loaded only when `lhook` injects `TweakLoader` and ElleKit applies the filter. In the crash images only `l8hybrid27.dylib` is present among the injected images (SpringBoard image 0; audiomxd image 0); `lhook`, `roothideinit`, `libinjector`, `libroothide`, and `l8roothidehooks` are absent [LOG].
2. **`SpringBoard`'s crashing process is the pre-session one.** `l8boot` waits for SpringBoard to be up `SB_SETTLE_SECONDS = 20` (`device/boothelper/l8boot.c:94,875`), then publishes `.lhook_enabled`, then kills SpringBoard so launchd respawns it with tweaks (`l8boot.c:1013`; comment `:27`). The current boot's `/var/mobile/jbboot.log` shows this exact sequence and `"l8boot: restarted SpringBoard (pid 36) so its tweaks load"` [HW]. On the Dec 22 crash boot, the crash report is pid `36`, `procLaunch 16:47:01.18`, capture `16:47:19.71` = 18.5 s of SpringBoard life — inside/before the enable window. `l8boot` restart only happens after; the crashing process cannot have loaded ElleKit tweaks. On the later `SpringBoard-2026-12-22-205323.ips` (pid `36`, 32.5 s after launch) the same pre-enable process is still the one crashing [HW]/[LOG]. In `device/launchdhook/lhook.c`, `lhook` intentionally co-inserts only `l8hybrid27.dylib` into `kHybrid27BootCritical` processes when `inject == 0` (`:801..803`, `:1127..1136`, `:1495..1522`), which explains the image list exactly.
3. **`audiomxd` is never a target even after enabling.** It is in `lhook`'s `kHybrid27BootCritical` list (`lhook.c:803`) so it gets only `l8hybrid27` at spawn, but it is not in `l8roothidehooks.plist` (`SpringBoard`, `lsd` only), and `l8boot`'s `restart_opted_in_daemons` target list (`l8boot.c:823..838`) does not include `audiomxd`. It runs from early boot (launch `16:47:02.79`) and crashes at `16:49:55` when a later wake gesture arrives, still with only `l8hybrid27`.
4. **`l8hybrid27.dylib` has no CMWake hook.** Its source/design (`device/hybrid27fix/l8hybrid27.c`) is a pure-C, PPL-safe set of five interposers (`sysctlbyname`, `IOConnectCallMethod`, `IOConnectCallScalarMethod`, `dlopen`, plus env scrub) with an explicit no-ObjC/no-Foundation build assertion; it does not touch CoreMotion. `l8roothidehooks` being absent is therefore sufficient for the abort to remain.

### Root cause

`24B156 CoreMotion +[CMWakeGestureManager toPropertyC:]` has a new strict enum contract (`state < 12`) and asserts on `false` for any `24B156`-unaware value. On this hybrid the `GestureReport` byte delivered from the 22H390 AOP/AppleSPU HID path is an out-of-range state (`>= 12`, deduced `12` Sleep), causing `SpringBoard` and `audiomxd` to `SIGABRT`. The Round 11 mapping lives in `l8roothidehooks`, which by construction is not loaded in the initial `SpringBoard` process (injection is enabled only after `l8boot` sees SpringBoard settle) and is filtered out of `audiomxd`; both processes only carry the early `l8hybrid27` insertion. Round 11's patch therefore cannot cover these crashes.

### Proposed fix

**Owning layer:** the hybrid kernel HID boundary that turns the 22H390 AOP/AppleSPU `gesture` report into a `24B156` `IOHIDEvent` payload, modeled on the existing `KernelHybridDevMotionResolver`/`KernelHybridHIDEventResolver` pattern. This is the only layer that runs before userland injection and covers every `24B156 CoreMotion` consumer (`SpringBoard`, `audiomxd`, and any later daemon).

1. Add a semantic kernel resolver (or extend the existing HID serialization resolver) that anchors on the `AppleSPU` gesture report construction/handling:
   - locate the `vendorDefinedEvent`/report construction path that handles usage page `0x0cff` and usage `3` (the 28-byte `gesture` report; Round 11 measured the descriptor), verifying unique instruction patterns, bounds, and stock words before patching;
   - locate the output payload buffer/length semantically (same pattern as `KernelHybridDevMotionResolver`: identify the output pointer and length, require `len >= 0x12`, copy all bytes unchanged);
   - sanitize **only** the two state bytes at payload offsets `0x10` (`startState`) and `0x11` (`endState`) through the same explicit table: `<= 11` pass-through, `12 -> 11`, `>= 13 -> 0`. Preserve report id, length, and every other byte. Never rewrite the whole payload or assume a fixed heap address.
2. Register it in the kernel hybrid plan (same cave/slack allocation and idempotent all-clean/all-patched verification as the other KernelHybrid resolvers); fail closed on missing/ambiguous anchors or insufficient cave space. Only apply in the hybrid plan (marker/build identity already selects the hybrid kernel), so stock A12 boots are untouched.
3. Keep the `l8roothidehooks` mapping as a marker-gated userland safety net, but do **not** rely on it for this bug. If a userland-only stopgap is required before the kernel patch: move the same sanitizer into `l8hybrid27.dylib` (which is already in both crashing processes pre-session) via resolved ObjC runtime symbols + a `CMWakeGestureManager` class lookup (requires relaxing `l8hybrid27`'s pure-C/no-ObjC build invariant and updating its five-interposer self-check); or add `audiomxd` to `l8roothidehooks.plist` and `l8boot`'s restart list, which still leaves the initial `SpringBoard` pre-enable race open.

**Why semantic, not a fixed offset:** the resolver identifies the gesture report by HID usage page/usage and the unique `vendorDefinedEvent` construction sequence, verifies the live payload length each execution, and bounds-checks before editing; the mapping itself is an explicit enum table (not a fixed address or byte offset chosen from one build). The state fields are the semantic `startState`/`endState` of `GestureReport`.

**Regression risk:** only values `>=12` change, and only in the hybrid kernel on the AOP wake path; `0..11` and all other bytes pass unchanged. A wrong anchor could corrupt unrelated HID reports, so the resolver must require the unique usage/descriptor match, pre-image validation, and fail closed. Mapping `12 -> 11` changes wake-gesture state semantics for 24B156 CoreMotion (Sleep becomes End), which is the same tradeoff Round 11 already accepted; test raise-to-wake and sleep transitions after reboot. The userland `l8hybrid27` alternative is higher risk because it would load ObjC swizzling into every process and contradict the existing build assertions.

### Smallest discriminating on-device test

Not run (read-only slice; requires a kernel-payload reboot and an operator gesture):
1. Positive: after applying the kernel resolver and booting, check no new `CoreMotion +0xc1b9c` `SpringBoard`/`audiomxd` `.ips` appears across a raise-to-wake gesture during early boot (`< 30 s`) and later; `springboard`/`audiomxd` stay alive and the display wake gesture still transitions sleep/wake.
2. Negative: on the unpatched kernel (or marker/build without the resolver) reproduce the same `CMWakeGesturePhonePrivateQueue` assert on `pid 36`/early `audiomxd` with a wake gesture; this confirms the test exercises the boundary rather than removing the gesture source.
3. Kernel-side oracle: resolve the plan and verify the exact patch records plus idempotent re-resolve; on-device, confirm the sanitized report bytes in a read-only HID trace if available. Do not claim the exact wake state semantics until the gesture is exercised.

---

## Changes made

- Wrote `docs/research/ROUND12_MEASURE_CMWAKE.md` only. No source, device, Apple, or jailbreak files changed.

## Not verified this round

- Which internal step returns nil in `SISceneUnderstanding` engine 1 (`espresso_create_context(0x2717,-1)` vs `espresso_network_add_net_from_file`/plan binding). The fix must observe the real init result; a create-context-only probe is not sufficient to prove success.
- Whether the 90-layer `SceneSegmentationLegacy` network lowers/accepts on engine 5 (MPS) once the substitution actually runs.
- The exact numeric `w2` beyond `>=12` (registers are clobbered at the assert; `12` is the enum deduction) and whether the 22H390 AOP/SPU emits it directly or the 24B156 field reading misaligns.
- Live positive/negative behavior of either proposed fix; both require operator-approved payload deploy/reboot and a real wake gesture/Measure launch.

## Round 12 implementation — Bug 1 (`l8measure` fallback)

- **Files changed:** `device/measurefix/l8measure.m`, `device/measurefix/test_l8measure.m`, `device/measurefix/build.sh` (comment only).
- **What changed:** removed the `Espresso::hardware::supports_platform(0x2717)` probe and `gSubstitute` gate entirely. With the trusted `<jbroot>/.liter8-hybrid27` marker armed, the existing arity/type-encoding-checked swizzles on `-[SISceneUnderstanding initMLNetworkWithComputeEngine:]` and `-[SIBaseNetworkEspresso initContext]` always install. The `initMLNetwork` hook forwards every non-1 engine unchanged and forwards the first engine-1 call unchanged; only when that real init returns `NO` does it set `gAneInitFailed` (atomic), and the next engine-1 call is sent to engine 5. The `initContext` ivar substitution is gated on the same failure flag and still restores the original `_engineType` when the stock call returns `NO`. A behavior change logs once with `raw_engine=1 substitute=5 result=<0|1>`. Marker trust checks (`lstat`, regular file, root-owned, no group/other write) and the lazy image-add callback are unchanged; marker absent/untrusted installs no swizzles (stock).
- **Verified (host / static):** `device/measurefix/build.sh` exit 0 (arm64+arm64e fat dylib, install-name/entitlement/no-ObjC-test-strings/adhoc-sign checks, host self-tests all pass). Host tests cover marker absent/directory/symlink/world-writable/group-writable -> no hooks; trusted marker -> both hooks; first engine-1 `YES` -> engine 5 never used and `initContext` stays stock engine 1; non-1 engines (0, 2, 5, 0x2716, 0x2717, 0x2718) passed through before and after failure; first engine-1 `NO` -> flag set, call not retried; second engine-1 call -> engine 5; `initContext` engine-1 sees 5 and restores 1 on `NO`; double-install idempotence. `Tests/roothide-workflow-tests.py` (21 tests, OK) and `Tests/l8-jbroot-tests.py` passed.
- **Needs device (unverified):** whether engine-5 substitution lets the 90-layer `SceneSegmentationLegacy` network succeed on MPS (or still fails in `add_net`/plan bind), and whether Measure later aborts in another ARKit technique (e.g. `ARCubemapCompletion init`). Exact on-device check after the parent deploys the rebuilt `l8measure.dylib`: launch Measure with the marker armed and confirm no `ARKitCore` `_prepareOnce+0x650` `SIGABRT`; in the unified log expect `l8measure: failure-observed engine5 fallback armed mlNetwork=1 initContext=1`, then `l8measure: engine 1 init returned NO...` and `l8measure: fallback raw_engine=1 substitute=5 result=1`. Negative control: rename/remove the marker, relaunch Measure and confirm it aborts at the same address with no `l8measure` log. If it still aborts with the marker armed, the `result=0` line proves the MPS plan/`add_net` failed and the next fix is in legacy network/engine-5 lowering.

---

## Round 12 implementation (Bug 2 — kernel HID boundary)

### Binary proof of the exact 22H390 -> 24B156 mismatch [STATIC]

Disassembly of `22H390` `aopfw-iphone11aop.RELEASE.im4p`, `24B156` `aopfw-iphone12aop.RELEASE.im4p`, `22H390` `com.apple.driver.AppleSPU`, and `24B156` `CoreMotion` established the exact wire-format mismatch:

1. **`22H390` AOP (`0x104e3c0..0x104e4a0`)** sends `type 6` Lift-To-Wake (`LTW`) reports on HID `{usagePage=0xff0c, usage=3}` with length **`24` (`0x18`) bytes**: `[0]=6, [1]=notification, [2]=startPose, [3]=viewPose, [4]=runMode, [5]=hostPowerState, [6]=inferredOrientation, [7]=isSuppressionActive, [8..15]=timestamp1, [16..23]=timestamp2`.
2. **`24B156` AOP (`0x10514b8..0x10515b8`) and `24B156` `CoreMotion` (`0x1a88fb2e8`, size table `0x1a8b359c0`)** expect `type 6` reports of length **`26` (`0x1a`) bytes**, inserting `config` at `[0x07]` and `propertyC` at `[0x08]`, shifting `isSuppressionActive` to `[0x09]` and timestamps to `[0x0a..0x19]`. Because `24 != 26`, `0x1a88fb2e8` sets `buf[0] = 0xff`; `CLGestureService` (`0x1a877f940`) then writes a fallback type-6 header covering only `buf[0..6]` and leaves stack bytes `buf[7]` (`config`) and `buf[8]` (`propertyC`) uninitialized. `onWakeUpdated:` copies `buf[0..25]` after an 8-byte C++ vtable pointer (`0x1a8780e20`), so `obj[0x0f]` (`buf[7]`) feeds `+toConfig:` (asserts `!= 5`) and `obj[0x10]` (`buf[8]`) feeds `+toPropertyC:` (asserts `< 12`).
3. **`22H390` `AppleSPUHIDDriver::handleInterruptReport` (`0xfffffff009437f10`)** tail-branches to `dispatchVendorDefinedEvent` (`0xfffffff00945e95c`), which calls `IOHIDEvent::vendorDefinedEvent(ts, usagePage, usage, 0, data, len, 0)` at `0xfffffff00945ea10`.

### What changed

- Added `Sources/Liter8Core/Resolvers/Kernel/KernelHybridWakeGestureResolver.swift` (`kernel-hybrid-wake-gesture`):
  - Semantically discovers the unique `AppleSPUHIDDriver::dispatchVendorDefinedEvent` call setup (`ldrb w8, [x19, #0x113] ... bl IOHIDEvent::vendorDefinedEvent; cbz x0, epilogue; mov x20, x0`) and verifies the `IOHIDEvent::vendorDefinedEvent` target (`pacibsp` + `strh w25/w24; stp w22, w21`, invariant under `KernelHybridDevMotionResolver`).
  - Emits 64 `PatchRecord`s (63-word shim in `com.apple.kernel.__TEXT_EXEC,__text` at `headSlackWords = 320`, `tailReserveWords = 2900`, disjoint from `IOMFB` `[256..275)` and `HIDEvent` `[512..681)`, plus 1 inline `bl` replacement).
  - Non-`{0xff0c, 3}`, `NULL`, and non-`type 6` reports tail-branch directly to `IOHIDEvent::vendorDefinedEvent` untouched.
  - `24`-byte `type 6` reports are expanded on a 16-byte-aligned stack buffer into the exact `26`-byte `24B156` layout (`config = 0`, `propertyC = 0`, `isSuppressionActive` and timestamps shifted `+2`) without mutating caller memory.
  - `26`-byte `type 6` reports get defense-in-depth bounds clamping (`propertyC`: `<= 11` unchanged, `12 -> 11`, `>= 13 -> 0`; `config`: `5 -> 0`; all other bytes and length preserved).
  - Fails closed on missing, ambiguous, mixed, or corrupted anchors/shims or insufficient cave space.
- Wired `KernelHybridWakeGestureResolver` into `KernelBootHybridSEPResolver` (`boot-hybrid-sep`) only in `Sources/Liter8Core/Resolvers/Kernel/KernelPlanResolvers.swift` and added CLI alias `hybrid-wake-gesture` in `Sources/Liter8CLI/Support.swift`.
- Added `Tests/Liter8CoreTests/Resolvers/Kernel/KernelHybridWakeGestureResolverTests.swift` and updated `Tests/Liter8CoreTests/Resolvers/ReleaseFixtureTests.swift` (`boot-hybrid-sep` record count `2115 -> 2179`).

### Verified vs unverified

- **Verified (static / host / fixture):**
  - Capstone ARM64 decode of all 63 emitted shim words (synthetic + real `22H390` kernelcache).
  - Native ARM64 host execution of the assembled 63-word shim across 1,799 test vectors (pass-through paths, 24B -> 26B layout remapping, exhaustive `config` 0..6 x `propertyC` 0..255 sweep, caller-buffer immutability).
  - Synthetic positive, idempotent re-resolve/re-apply, and 10 fail-closed negative tests.
  - Real `22H390` kernelcache fixture: 64 records, strict cave containment in `com.apple.kernel.__TEXT_EXEC,__text`, full `boot-hybrid-sep` plan (`2179` records, zero overlap with all siblings), `boot-sep` untouched (`274` records), guarded apply + idempotent re-resolve/re-apply; real `24B156` `kc24.bin` fails closed.
- **Unverified (needs real device):**
  - Live boot on `iPhone11,6` (`d331pap`) with rebuilt `boot-hybrid-sep` kernelcache and real raise-to-wake / sleep gesture delivery to `SpringBoard` and `audiomxd`.

### Exact on-device check after deploy

1. Rebuild and boot the `boot-hybrid-sep` kernelcache on `iPhone11,6` (`d331pap`).
2. Perform raise-to-wake and sleep transitions during early boot (`< 30 s`, before `l8boot` enables `lhook`/ElleKit) and after `SpringBoard` restarts.
3. Confirm via `./tools/sshdev`:
   - Zero new `SpringBoard-*.ips` or `audiomxd-*.ips` crashes containing `CMWakeGesturePhonePrivateQueue` / `CoreMotion +0xc1b9c` (`toPropertyC:`).
   - `SpringBoard` and `audiomxd` stay up across raise-to-wake gestures, and raise-to-wake still wakes the display cleanly.
   - No `Undecodable data` fault spam from `CLGestureService::onGestureService` in unified logs when raising the phone.
