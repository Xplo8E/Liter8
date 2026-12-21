# Round 10 - `Measure` / ARKit / ANE: exact ABI specification and clean architecture

- **Date:** 2026-12-21
- **Agent:** `measure-arkit-ane` (research slice, read-only)
- **Repo HEAD:** `630ba94`
- **Device class:** iPhone XS Max (`D331p`, A12 / `h11`), `24B156` (iOS 27.2.1) userland on `22H390` (iOS 18.7.12, `xnu-11417.140.69.706.66`) kernel/SEP. Live device `uname -r` = `24.6.0`.
- **Method:** host-only static analysis plus read-only device log capture. No device writes, no repo source changes. The only file written is this report.
- **Inputs (read-only):**
  - `22H390` KEXT: `firmware-research/22H390/slices/slice3/survey-d331p/kernelcache.release.iPhone11` -> `ipsw kernel extract com.apple.driver.AppleH11ANEInterface` (`8.600.6`, `1,036,872` B, base `0xfffffff0073a37c0`)
  - `24B156` KEXT: `firmware-research/24B156/cryptex-sys/extracted/kernelcache.release.iphone12` -> `ipsw kernel dec` -> `ipsw kernel extract` (`10.102.4`, `1,926,264` B, base `0xfffffff007468c50`)
  - `24B156` DSC: `/Volumes/RaveB24B156.D421D431SystemCryptex/System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64e` -> `ipsw dyld extract {ANEServices,SceneIntelligence,Espresso} --slide`
  - Device, read-only: `tools/sshdev` + `/private/var/root/oslog --info`

Both KEXT sizes reproduce Round 9 exactly, which confirms the same inputs were used.

## Evidence classes

| Tag | Meaning |
| --- | --- |
| **[S]** Static verified | Instruction, struct field, table entry or string read directly from the binary at a cited address |
| **[H]** Hash/container | Cryptographic or container-level identity of a file |
| **[L]** Live device | Observed on the running device through read-only `sshdev` / `oslog` / `ioreg` |
| **[I]** Inference | Reasoned from [S]/[H]/[L] evidence but not itself directly observed |

`.ips` crash files were **not** available: the device CrashReporter directories hold `0` `.ips` files **[L]**, so the `Measure` abort itself could not be re-read this round.

---

## 1. Headline conclusions

| # | Question | Answer | Class |
| --- | --- | --- | --- |
| Q1 | `H11ANEInUserClient` ABI diff | Confirmed and completed. Selector counts `50 -> 16` (`H11ANEInUserClient`) and `9 -> 11` (`H11ANEInDirectPathClient`). `sel 0` `0x60 -> 0x88`. `sel 2/3`, `7`, `8/9` all changed meaning and size. `sel 4/5/6` unchanged. | [S] |
| Q2 | Which selectors does 27 userland actually need? | `0,2,3,4,5,6,7,8,9,10`. `sel 1` (close) uses `IOConnectRelease`, not the struct method. `sel 11..15` are never called by `ANEServicesDevice`. | [S] |
| Q3 | Engine requested by `SISceneUnderstanding` | `computeEngine == 1` maps to `0x2717`; anything else maps to `5`. A second site, `-[SIBaseNetworkEspresso initContext]`, maps an ivar `0 -> 5`, `1 -> 0x2717`. These are the only two `0x2717` immediates in `SceneIntelligence`. | [S] |
| Q4 | Is `0x2717` legitimate in 27 Espresso? | Yes. `pre_validate_context` queries `supports_platform(0x2717)`, `adjust_espresso_engine` special-cases `0x2716` **and** `0x2717` together (VM-only), and `cpp_platform_from_c_api` passes `0x2716..0x271b` through unchanged. `0x2717` is not an unknown id. | [S] |
| Q5 | Does the ANE path fail on device? | Yes, and it is the *same* failure the 27 userland expects to avoid. `aned` logs `ANE device not open` and Vision's ANE plan fails with `ANECF error ... Program load failure (0x3)`. `H11ANEInUserClient` node count is `0`. | [L] |
| Q6 | Is `SceneSegmentationLegacy.mlmodelc` ANE-capable? | No ANE segment. The `model.espresso.net` JSON contains zero `ane`/`h11`/`h12` tokens. | [S] |
| Q7 | Is a kernel-side ABI bridge needed? | No. The kernel KEXT is not the layer that must change: the only mismatch is the `0x88` vs `0x60` struct size in one selector, and it is reachable only through 27 `ANEServices` <-> 18.7 kext. A **userland** translation is the correct boundary. | [I] |

---

## 2. Q1 - exact `H11ANEInUserClient` ABI diff (verified)

Neither KEXT has a symbol table (`nsyms 0`), so tables were located from the
`IOExternalMethodDispatch2022` install sites and parsed directly.

`IOExternalMethodDispatch2022` is `40` bytes:
`{ IOExternalMethodAction action; uint32_t checkScalarInputCount; uint32_t checkStructureInputSize; uint32_t checkScalarOutputCount; uint32_t checkStructureOutputSize; uint32_t allowedDirection; uint32_t reserved[3]; }`

The `action` field is a PAC-signed pointer whose low `32` bits plus the module
`__TEXT` base are the handler address. This was confirmed empirically:
`action & 0xffffffff == 0x01da41cc` at `0xfffffff008da81cc` for `22H390`
(`0x7004000 + 0x1da41cc`), and `0x019c8f58` at `0xfffffff0089ccf58` for `24B156`
(`0x7004000 + 0x19c8f58`) **[S]**.

### 2.1 Install sites (counts are read from the `mov w4, #count` at the site)

| Image | Dispatch table | Count | Install site |
| --- | --- | ---: | --- |
| `22H390` | `H11ANEInUserClient` @ `0xfffffff007b9b628` | `50` (`mov w4,#0x32`) | `0xfffffff008daa3d4` |
| `22H390` | `H11ANEInDirectPathClient` @ `0xfffffff007b9b4c0` | `9` (`mov w4,#0x9`) | `0xfffffff008da95bc` |
| `24B156` | `H11ANEInUserClient` @ `0xfffffff007de58a8` | `16` (`mov w4,#0x10`) | `0xfffffff0089cbe9c` |
| `24B156` | `H11ANEInDirectPathClient` @ `0xfffffff007de5b28` | `11` (`mov w4,#0xb`) | `0xfffffff0089cc0a0` |

### 2.2 `H11ANEInUserClient` selector table

| Sel | `22H390` (`8.600.6`) | `24B156` (`10.102.4`) | Role | Verdict |
| ---: | --- | --- | --- | --- |
| 0 | `0/0x60/0/0x60` | `0/0x88/0/0x88` | `ANE_DeviceOpen` | **incompatible** (`+0x28` B) |
| 1 | `0/0/0/0` | `0/0/0/0` | `ANE_DeviceClose` | match |
| 2 | `1/0x948/0/0x28` | `0/0x20/0/0` | `22H390` `ANE_ProgramCreate` phase 1 -> `24B156` `ANE_DoProgramCreate` | **incompatible** |
| 3 | `0/0xd98/0/0` | `0/0x20/0/0` | `22H390` `ANE_ProgramCreate` phase 2 -> `24B156` `ANE_PopulateProgramOutput` | **incompatible** |
| 4 | `0/0x38/0/0x38` | `0/0x38/0/0x38` | `ANE_ProgramPrepare` | match |
| 5 | `0/0x38/0/0` | `0/0x38/0/0` | `ANE_ProgramUnprepare` | match |
| 6 | `0/0x10/0/0` | `0/0x10/0/0` | `ANE_ProgramDestroy` | match |
| 7 | `0/0/0/0x20` | `0/0/0/0x80` | `22H390` `_ANE_ProgramCreateInstance` phase 1 -> `24B156` `ANE_GetStatus` | **incompatible** |
| 8 | `0/0x20/0/0` | `0/0x20/0/0` | `22H390` `_ANE_ProgramCreateInstance` phase 2 -> `24B156` `ANE_DoProgramCreateInstance` | same size, **different meaning** |
| 9 | `0/0/0/0` | `0/0x20/0/0` | `24B156` `ANE_DoProgramCreateInstance` (2nd) | **incompatible** |
| 10 | `0/0/0/0` | `0/0x10/0/0x18` | `24B156` `ANE_ProgramChainingPrepare` | **incompatible** |
| 11..15 | (present, scalar-only) | unpopulated | - | - |
| 16..49 | scalar-only, `22H390`-only | absent | debug/query surface | removed |

Round 9's table is reproduced exactly **[S]**.

### 2.3 `H11ANEInDirectPathClient` selector table

| Sel | `22H390` | `24B156` | Verdict |
| ---: | --- | --- | --- |
| 0 | `0/0x60/0/0x60` | `0/0x88/0/0x88` | **incompatible** |
| 1 | `0/0/0/0` | `0/0/0/0` | match |
| 2 | `1/0x948/0/0x28` | `1/0xc50/0/0x40` | **incompatible** |
| 3 | `0/0x28/0/0` | `0/0x28/0/0` | match sizes, fields unverified |
| 4 | `0/0xc20/0/0` | `0/0xc20/0/0` | match sizes, fields unverified |
| 5 | `1/0x828/1/0` | `1/0x828/1/0` | match sizes, fields unverified |
| 6 | `0/0x828/0/0` | `0/0x828/0/0` | match sizes, fields unverified |
| 7 | `0/0x10/0/0x18` | `0/0x10/0/0x18` | match sizes, fields unverified |
| 8 | `0/0x20/0/0` | `0/0x20/0/0` | match sizes, fields unverified |
| 9 | - | `0/0x208/1/0` | added in `24B156` |
| 10 | - | `1/0/0/0` | added in `24B156` |

### 2.4 Field-level struct evidence (evidence only, not a recipe)

**`sel 0` `ANE_DeviceOpen`.**

`22H390` handler `0xfffffff008da81cc` **[S]**:
```
0x8da81dc:  ldr  w8, [x2, #0x38]    ; input struct size from IOExternalMethodArguments
0x8da81e0:  cmp  w8, #0x60
0x8da81e4:  b.lo -> 0xe00002c2       ; kIOReturnBadArgument
0x8da81ec:  ldr  w8, [x2, #0x60]    ; output struct capacity
0x8da81f0:  cmp  w8, #0x60
0x8da81f4:  b.lo -> 0xe00002c2
0x8da81fc:  ldr  x0, [x20, #0x58]    ; output buffer
0x8da8200:  ldr  x1, [x20, #0x30]    ; input buffer
0x8da8204:  mov  w2, #0x60
0x8da8208:  bl   memcpy            ; exactly 0x60 bytes
```
So the 18.7 struct is `0x60` bytes of pure in/out buffer, and the driver never reads
`+0x60..+0x88`.

`24B156` handler `0xfffffff0089ccf58` **[S]**:
```
0x89cd01c:  ldr  w8, [x20, #0x38] ; cmp w8, #0x88 ; b.lo -> 0xe00002c2
0x89cd028:  ldr  w8, [x20, #0x60] ; cmp w8, #0x88 ; b.lo -> 0xe00002c2
0x89cd034:  ldr  x8, [x20, #0x58]    ; output
0x89cd038:  ldr  x9, [x20, #0x30]    ; input
0x89cd03c:  ldp  q0,q1, [x9]         ; +0x00..+0x20
0x89cd040:  ldp  q2,q3, [x9, #0x20]  ; +0x20..+0x40
0x89cd044:  ldp  q4,q5, [x9, #0x40]  ; +0x40..+0x60
0x89cd048:  ldp  q6,q7, [x9, #0x60]  ; +0x60..+0x80
0x89cd04c:  ldr  x9, [x9, #0x80]     ; +0x80..+0x88
0x89cd050:  str  x9, [x8, #0x80]
0x89cd054:  stp  q6,q7, [x8, #0x60]
0x89cd058:  stp  q4,q5, [x8, #0x40]
0x89cd05c:  stp  q2,q3, [x8, #0x20]
0x89cd060:  stp  q0,q1, [x8]
```
The delta is one `q` pair (`+0x60..+0x80`) plus one `x` (`+0x80..+0x88`).

**`sel 2/3` `ProgramCreate`.** `22H390` `sel 2` handler `0xfffffff008da8264`
returns `0xe00002c7` unconditionally, and `sel 3` handler `0xfffffff008da8274`
forwards `[x2,#0x30] -> [x1,#0x10] -> outPtr` into `ANE_ProgramCreate`
(`0xfffffff008daa8e0`) **[S]**. `24B156` `sel 2` handler `0xfffffff0089cd198` **[S]**:
```
0x89cd260:  ldr  x1, [x20, #0x30]   ; input struct
0x89cd264:  ldr  x8, [x1, #0x8]     ; program blob size
0x89cd268:  cmp  x8, #0xd88
0x89cd26c:  b.ne -> error log + 0xe00002c2
0x89cd270:  ldr  x9, [x1, #0x18]    ; output slab size
0x89cd274:  cmp  x9, #0xe8
0x89cd278:  b.ne -> error log + 0xe00002c2
```
So the `0x20`-byte request header carries `{ +0x08 = program blob length (0xd88), +0x18 = output slab length (0xe8) }`, and the driver-side error string is
`"ANEUserClient::%s: invalid argument, inputSize: %llu, expected: %lu, outputSize: %llu, expected: %lu"` **[S]**.

**`sel 7` `GetStatus`.** `22H390` `sel 7` handler `0xfffffff008da8334` is a pure
virtual dispatch on `[x0,#0xd8]` with vtable offset `0x5d0` **[S]**. `24B156`
`sel 7` handler `0xfffffff0089c980c` is dominated by a debug-log prologue
(`data_fffffff00ae14ef8` log gate) and writes `[x20,#0x800]` from the caller struct
at `0xfffffff0089c9980`, then calls `0xfffffff0089debe4` **[S]**. The output grew
`0x20 -> 0x80`.

**`sel 8/9` `ProgramCreateInstance`.** `22H390` `sel 8` handler
`0xfffffff008da8370` validates the two inline lengths at `[x20,#0x8]` and
`[x20,#0x18]` **[S]**:
```
0x8da838c:  mov  w8, #0x2738 ; movk w8, #0xb, lsl #0x10     ; 0xb2738
0x8da8394:  mov  w9, #0xaf98 ; movk w9, #0x1, lsl #0x10     ; 0x1af98
0x8da839c:  ldr  x20, [x2, #0x30]
0x8da83a0:  ldr  x10, [x20, #0x8]
0x8da83a4:  ldr  x11, [x20, #0x18]
0x8da83a8:  cmp  x10, x9
0x8da83ac:  ccmp x11, x8, #0, eq
0x8da83b0:  b.eq ...
```
So 18.7 needs `stIn == 0x1af98` and `stOut == 0xb2738` inline. The 27 side takes
`0x20` and builds the header plus a variable slab internally (`numProcs*0xb40 + (numInputs+numOutputs)*0x294`, per Round 9). Round 9's `ProgramCreateInstance` input comparison (`0x1af98 -> 0x1ac918`) is a different selector's numbers and is **not** re-verified here.

### 2.5 What 27 userland actually calls

From `ANEServices` (`LC_SOURCE_VERSION 10.102.4.0.0`, matching the KEXT) **[S]**,
every `IOConnectCallStructMethod` site was resolved to its enclosing C++ symbol:

| Selector | In size | Enclosing symbol |
| ---: | --- | --- |
| 0 | `0x88` | `ANEServicesDevice::ANEDeviceOpen(...)` and `ANEHWDeviceDebug::ANEHWDeviceOpen(...)` |
| 2 | `0x20` | `ANEServicesDevice::ANE_ProgramCreate(...)` |
| 3 | `0x20` | `ANEServicesDevice::ANE_ProgramCreate(...)` |
| 4 | `0x38` | `ANEServicesDevice::ANE_ProgramPrepare(...)` |
| 5 | `0x38` | `ANEServicesDevice::ANE_ProgramUnprepare(...)` |
| 6 | `0x10` | `ANEServicesDevice::ANE_ProgramDestroy(...)` |
| 7 | out only / `0x10` | `ANEServicesDevice::ANE_GetStatus(...)`, `ANEServicesDevice::ANE_SessionHintRequest(...)` |
| 8 | `0x20` | `ANEServicesDevice::ANE_ProgramCreateInstance(...)` |
| 9 | `0x20` | `ANEServicesDevice::ANE_ProgramCreateInstance(...)` |
| 10 | `0x10` | `ANEServicesDevice::ANE_ProgramChainingPrepare(...)` |
| 6 | `0x828` | `ANEServicesDevice::ANE_ProgramMemoryUnMapRequest(...)` |

Selectors `12`, `30` and `44` appear only in `ANEHWDeviceDebug` (`ANE_GetTime`,
`ANE_GetClientsInfo`, `ANE_FlushTraceBuffer`) and are **not** part of the normal
device path.

`ANEDeviceClose` makes no `IOConnectCall*Method` call at all: it releases the
connection (`IOConnectRelease`-style), which dispatches `sel 1` through the
kernel's close path rather than through the struct method **[S/I]**.

---

## 3. Q2 - `SceneIntelligence` engine selection and Espresso handling

### 3.1 `-[SISceneUnderstanding initMLNetworkWithComputeEngine:]` `0x2a870050c` [S]

```
0x2a870053c:  cmp  x2, #0x1
0x2a8700540:  mov  w8, #0x5
0x2a8700544:  mov  w9, #0x2717
0x2a8700548:  csel w0, w9, w8, eq        ; x2==1 -> 0x2717, else 5
0x2a870054c:  mov  w1, #0xffffffff       ; device = default
0x2a8700550:  bl   espresso_create_context
0x2a8700554:  str  x0, [x21, #0x8]
0x2a8700558:  cbz  x0, loc_2a8700664     ; NULL -> initializer fails
```
`eq` true selects `w9 = 0x2717`. The caller `-[ARSISemanticSegmentationTechnique _prepareOnce:]`
passes `w2 = 1` at `0x2c3531bac` and again at `0x2c3531dc8` for the non-legacy branch
(Round 9 Phase 2.5). **The requested engine is `0x2717`.**

### 3.2 `-[SIBaseNetworkEspresso initContext]` `0x2a8714474` [S]

```
0x2a871448c:  ldr  x8, [x0, #0xd8]       ; engine ivar
0x2a8714490:  cmp  x8, #0
0x2a8714494:  mov  w9, #0x5
0x2a8714498:  csel w9, w9, wzr, eq       ; 0 -> 5, else 0
0x2a871449c:  cmp  x8, #0x1
0x2a87144a0:  mov  w8, #0x2717
0x2a87144a4:  csel w0, w8, w9, eq        ; 1 -> 0x2717
0x2a87144ac:  bl   espresso_create_context
```
This is the **only other** `0x2717` immediate in `SceneIntelligence` **[S]**. The
engine value space in this framework is therefore `{0 -> 5, 1 -> 0x2717}` at
these two sites. There is **no** code path in `SceneIntelligence` that requests
CPU (`0`) or the generic ANE id (`0x2716`) for these networks.

### 3.3 Espresso treats `0x2717` as a first-class engine [S]

`pre_validate_context(engine, device)` `0x1950d4a60`:
```
0x1950d4a74:  mov  w8, #0x138b
0x1950d4a78:  cmp  w8, w0, lsr #0x1     ; (engine >> 1) == 0x138b  <=>  engine in 0x2716..0x2717
0x1950d4a7c:  b.ne loc_1950d4a8c
0x1950d4a80:  mov  w0, #0x2717
0x1950d4a84:  bl   Espresso::hardware::supports_platform
0x1950d4a88:  cbz  w0, loc_1950d4acc     ; unsupported -> return 0
```
`adjust_espresso_engine` `0x1950d4848` special-cases `0x2716` **and** `0x2717` together:
both are logged as `"VM gate: passing through engine=%d"`, and their device is pinned to `-1`.
The other engines are forced to CPU in a VM with
`"VM detected: Adjusted requested context from (eng=%d dev=%d) to (eng=%d dev=%d)"`.
On real hardware neither branch fires for a non-VM **[S]**.

`Espresso::keys_translation::cpp_platform_from_c_api` `0x1953b2844` passes
`0x2716..0x271b` through unchanged (`w8 = engine - 0x2716; cmp w8,#6; b.lo -> return`),
while engine `5` maps to `0xc350` **[S]**.

`Espresso` links `ANECompiler`, `AppleNeuralEngine` and `ANEServices` directly **[S]**,
so the ANE path is a normal Espresso backend in 27.

Consequence: `espresso_create_context(0x2717, -1)` returns non-NULL exactly when
`Espresso::hardware::supports_platform(0x2717)` is true. If ANE is unavailable,
`create_context` returns `NULL` and `initMLNetworkWithComputeEngine:` fails at
`0x2a8700558` **before** any `add_net` **[I]** from [S].

### 3.4 Does `SceneSegmentationLegacy` execute cleanly on engine `5`?

Partly answered:
- The model directory on device is exactly `model.espresso.net`, `model.espresso.shape`, `model.espresso.weights` **[L]**, matching Round 9 hashes.
- The net JSON contains **no** `ane`, `h11` or `h12` tokens **[L]**, so it has no ANE segment.
- It is nonetheless requested on `0x2717` by the code **[S]**. Whether an ANE-targeted Espresso plan accepts an ANE-less network at `espresso_network_add_net_from_file` is **not verified**; it needs a device-side Espresso trace.

If the plan were instead built on engine `5`, it would be an MPS plan. MPS is present
(`Espresso` links `MetalPerformanceShaders` and `MetalPerformanceShadersGraph`) **[S]**,
but whether every op in this legacy network lowers on MPS is untested.

### 3.5 `ARSISemanticSegmentationTechnique`

Round 9 Phase 2.5's reading is not re-derived this round. What this round adds is the
engine-value consequence: both branches of `_prepareOnce:` pass `1`, which reaches
`0x2717`, so both the legacy and non-legacy segmentation techniques depend on the ANE
context being creatable.

---

## 4. Q3 - live device (read-only) [L]

| Probe | Result |
| --- | --- |
| `ioreg -r -c H11ANEInUserClient` | `0` nodes |
| `ioreg -r -c H11ANEIn` `FirmwareLoaded` | `Yes` |
| `IOPowerManagement` | `{"DevicePowerState"=0,"CurrentPowerState"=0,"CapabilityFlags"=0,"MaxPowerState"=1}` |
| `DeviceProperties` | `ANEDevicePropertyTypeANEArchitectureTypeStr="h11"`, `ANECPUSubType=1`, `ANEVersion=17`, `ANEMinorVersion=17`, `NumANECores=8` |
| `aned` | running as pid `26680` |
| `oslog --info` | repeating `aned: ANE device not open` (Error) |
| `oslog --info` | repeating `mediaanalysisd: Could not build inference plan - ANECF error: failed to load ANE model file:///System/Library/Frameworks/Vision.framework/anodv5_drop1_8b.espresso.net ... Program load failure (0x3) (DESIGN)` |
| `.ips` crash files | `0` in `/var/mobile/Library/Logs/CrashReporter/` |
| `Measure.app` | not at `/Applications`; no new `arkit`/`Measure` log lines captured |

The `aned` error is the direct on-device confirmation of the `H11ANEInUserClient`
open failure: `ANEDeviceOpen` cannot complete, so the device object stays `NULL`
and `aned` reports `ANE device not open` **[L]** vs **[S]** for the ABI cause.

`ANEDevicePropertyANEVersion=17` / `h11` also confirms the firmware's own view of
the architecture, which is what makes the `h11` asset slice the correct one.

---

## 5. Q4 - proper long-term architecture (zero hacks)

### 5.1 Option (a) - real `H11ANEIn` ABI bridge

**Exact required scope if it were ever built** (from section 2, evidence only):

| Surface | 18.7 | 27 | Bridge work |
| --- | --- | --- | --- |
| `DeviceOpen` | `0x60` in/out | `0x88` in/out | translate `0x88 -> 0x60`, pad output `+0x60..+0x88` |
| `ProgramCreate` | `sel 2` (`0x948`) + `sel 3` (`0xd98`) | `sel 2` (`0x20`) header + slab `0xd88/0xe8`, `sel 3` (`0x20`) | split/merge two-phase, rewrite internal pointers |
| `GetStatus` | `sel 7` out `0x20` | `sel 7` out `0x80` | field mapping, `0x60` B unverified |
| `ProgramCreateInstance` | `sel 7/8` inline `0x1af98/0xb2738` | `sel 8/9` header `0x20` + slab | full slab layout + pointer fix-ups |
| `ProgramChainingPrepare` | (other selector) | `sel 10` `0x10/0x18` | map to 18.7 equivalent |
| `DirectPathClient` | `9` sels | `11` sels | `sel 0`, `sel 2` incompatible |

**Verdict: not the right boundary.** The struct is opaque to userland (it is
filled by `ANEServices` and consumed by the KEXT), the two-phase slab is allocated
by the caller in 27 but by the KEXT in 18.7, and every field past `+0x60` would
have to be semantically decoded. That is a multi-week reverse-engineering effort
with a real chance of a non-lossless mapping, and a wrong mapping can wedge the ANE
or corrupt program state. This is the same conclusion as Round 9 Q5, re-derived.

### 5.2 Option (b) - truthful capability reporting and graceful engine-5 fallback

The ANE is genuinely unavailable, so reporting it truthfully is not a hack; it is
the correct behavior. A bridge that pretends the ANE works would be the hack.

**Clean hook boundary:** `Espresso::hardware::supports_platform(platform)` `0x1950d4af0`.
It is the single function `pre_validate_context` consults for `0x2717`, and its answer
already controls whether `espresso_create_context` returns `NULL` **[S]**. Two clean shapes:

1. **No hook at all (preferred).** Let `supports_platform` answer `false`, so
   `create_context` returns `NULL` and the caller takes its documented failure path.
   The problem is that `SISceneUnderstanding` does **not** retry with engine `5`:
   `csel` is a one-shot choice and `cbz x0` jumps straight to failure **[S]**.
   So without a retry, "graceful" only means "fails cleanly instead of aborting".
2. **Narrow retry hook.** Interpose only the `SceneIntelligence` private
   initializers (`initMLNetworkWithComputeEngine:`, `initContext`) so that a
   `NULL` context for `0x2717` is retried once with engine `5`, and the resulting
   `_context` engine field is what the rest of the method sees. Keep the hook
   marker-gated and pass-through by default, like `l8hybrid27.c` already does for
   `IOConnectCallStructMethod`. This is a 2-site, ~40-line change and it needs no
   ANE ABI knowledge.

**Is a semantic check or `l8hybrid27` capability hook warranted?** A capability check
is warranted but it should be a *query*, not a faked capability: probe
`Espresso::hardware::supports_platform(0x2717)` (or `ioreg -c H11ANEInUserClient`
non-empty) once at start-up and only then decide whether to retry on `5`. Do **not**
report ANE as supported when `aned` says `ANE device not open`.

**Caveat, must be tested:** the model has no ANE segment, but it also has never been shown to run on MPS. The retry fixes the *context* failure only. If `add_net` then fails on the MPS plan, the abort returns and the next step is a per-op trace.

### 5.3 Option (c) - what belongs in `hybrid_board_assets.py` for `h11/`

Current state (`scripts/hybrid_board_assets.py` `asset_roots_for_board`):
- `("ane", "System/Library/PrivateFrameworks/SceneIntelligence.framework/h11")`
- `7` `ImagingNetworks` models x `4` suffixes (`.H11.espresso.{hwx,net,precompilation_info,shape}`)
- `3` `.H11.E5.espresso.bundle` (`personsemantics-preview`, `personsemantics-u8-v3`, `smartcam_5_2_0`)
- `_collect_donor_files` copies whole directories file-for-file and fails closed on symlinks or non-regular files.

Assessment: the `h11/` roots are **already the correct shape** for
`SIPersonDetectorAlgorithm` / `SIPeopleSegmentationAlgorithm` /
`SISceneSegmentationAlgorithm` (Round 9 Q4). What is missing is not an asset but a
*consumer check*: nothing in the list is read by `SISceneUnderstanding`, so adding
more `h11/` assets cannot fix `Measure`'s legacy path. Recommendation: leave the
`ane` roots as they are, and do **not** add `SceneSegmentationLegacy.mlmodelc` to
the asset list (its `h11/` subdirectory is already inert for this code path, and the
model files themselves are stock and hash-identical between 18.7 and 27).

### 5.4 Ranked recommendation

| Rank | Action | Cost | Fixes `Measure`? | Risk |
| ---: | --- | --- | --- | --- |
| 1 | Marker-gated retry of `SceneIntelligence` ANE context on engine `5` (option b.2), plus a start-up capability probe | ~40 lines C | Maybe (context failure only) | Low; pass-through default |
| 2 | Keep `h11/` asset staging unchanged (option c) | 0 | No | None |
| 3 | Userland `ANEServices` donor shim for the ANE stack generally (Round 9's option 1) | Days; needs 18.7 donor binary | ANE generally, not necessarily `Measure` | Medium |
| 4 | Kernel `H11ANEIn` ABI bridge (option a) | Multi-week | ANE generally | High |

### 5.5 Verification plan

1. **Static:** re-run the selector-table parse on any new firmware pair and diff against section 2. Add a unit test asserting the `sel 0` `0x60`/`0x88` constants when a `H11ANEIn` resolver is ever added.
2. **Host:** unit-test the retry hook with a mocked `espresso_create_context` returning `NULL` for `0x2717` and non-`NULL` for `5`; assert exactly one retry and that the marker-off path makes zero extra calls.
3. **Device, read-only:** after the hook, `oslog --info` must no longer show `aned: ANE device not open` for the retried plan, and `Measure` must either launch or fail with a *different* message than `SISceneUnderstandingAlgorithm could not be initialized`. Capture the Espresso log for `Could not add espresso network` vs a context failure, which is the discriminator Round 9 left open.
4. **Negative:** with the marker absent, behavior must be byte-identical to stock (no retry, same abort) so the hook cannot mask a real ANE regression.

---

## 6. Not verified

- Whether `add_net` fails after a successful engine-`5` context (needs a device Espresso trace).
- Field layouts of the selectors whose sizes match (`sel 1,4,5,6`, `DirectPath 3..8`).
- The `0x60`-byte tail fields of the 27 `sel 0` output struct (`+0x60..+0x88`) beyond the fact that they are copied.
- `ProgramCreateInstance` slab layout (`0xb40`, `0x294` per Round 9) - not re-derived this round.
- No `.ips` was available, so the `Measure` abort was not re-read.
- The `sel 1` close path was inferred from the absence of an `IOConnectCall*Method` call in `ANEDeviceClose`, not from reading `IOConnectRelease` itself.

---

## Verdict

**PASS** - the ABI diff is independently reproduced and completed, the engine request is pinned to `0x2717` at exactly two sites, Espresso's first-class handling of `0x2717` is verified, the device confirms the ANE open failure with `aned: ANE device not open`, and the recommended architecture is a small marker-gated engine-`5` retry in `SceneIntelligence` rather than any kernel ABI bridge.
